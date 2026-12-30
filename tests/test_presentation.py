"""Synthetic geometry tests plus the real scan/PIN workflow with stubbed models."""
from types import SimpleNamespace
import cv2
import numpy as np
import pytest
from accesscontrol.presentation import inspect_frame, PresentationCheck
from accesscontrol.service import AccessService
from accesscontrol.config import DEFAULT_SETTINGS

BOX=(250,150,140,180)

def scene(border=True):
    frame=np.full((480,640,3),30,np.uint8)
    if border:
        cv2.rectangle(frame,(170,60),(470,430),(230,230,230),-1)
    frame[150:330,250:390]=np.random.default_rng(7).integers(20,220,(180,140,3),dtype=np.uint8)
    return frame


def test_border_encloses_face_and_requires_distinct_continuous_frames():
    assert inspect_frame(scene(),BOX)['border_box'] is not None
    assert inspect_frame(scene(False),BOX)['border_box'] is None
    assert inspect_frame(scene(),(20,150,100,100))['border_box'] is None
    check=PresentationCheck()
    obs=dict(result='face',camera_id=1,user_id=7,box=BOX)
    for t in (1,1,1.15):
        assert not check.update(obs,scene(),t)['border_confirmed']
    assert check.update(obs,scene(),1.31)['border_confirmed']
    assert not check.update(dict(obs,user_id=8),scene(),1.46)['border_confirmed']
    assert not check.update(obs,scene(),3)['border_confirmed']
    check.update(dict(obs,result='no_face'),scene(),3.15)
    assert not check.samples


@pytest.mark.parametrize('pad,border,expected',[
    ('live',True,('denied','presentation_border_suspected')),
    ('uncertain',True,('denied','presentation_border_suspected')),
    ('spoof',True,('denied','presentation_border_suspected')),
    ('spoof',False,('denied','spoof_suspected')),
    ('uncertain',False,('retry','antispoof_uncertain')),
])
def test_scan_border_is_only_supporting_evidence(monkeypatch,pad,border,expected):
    service,now,records=make_service(monkeypatch,scene(border),BOX,pad)
    result=service.scan()
    assert (result['outcome'],result['reason'])==expected
    assert service.pending is None
    if border:
        assert records[-1][1][0]['presentation']['border_confirmed']
    if result['outcome']!='granted':
        with pytest.raises(ValueError): service.submit_pin('5937')


def make_service(monkeypatch,frame,box,pad='live'):
    from accesscontrol import service as module
    now=[100.0];records=[]
    monkeypatch.setattr(module.time,'monotonic',lambda:now[0])
    def finish(aid,decision,observations=()):
        records.append((decision,observations))
        return decision.outcome,decision.reason
    db=SimpleNamespace(settings=lambda:(1,dict(DEFAULT_SETTINGS,scan_timeout_seconds=1.5)),
        templates=lambda *a:[object()],start_attempt=lambda *a:1,finish_attempt=finish)
    s=AccessService(db,{'single_camera_test':True})
    s.cameras=[SimpleNamespace(snapshot=lambda *args:dict(frame=frame,device={'id':1},state='online',timestamp=now[0]))]
    s.engine=SimpleNamespace(identifier='test',observe=lambda *args:dict(result='face',camera_id=1,user_id=7,status='active',score=95,box=box))
    s.antispoof=SimpleNamespace(evaluate=lambda *a:dict(state=pad))
    s.cancel=SimpleNamespace(clear=lambda:None,is_set=lambda:False,wait=lambda seconds:now.__setitem__(0,now[0]+seconds))
    return s,now,records


def test_quality_waits_for_focus_then_retries_and_can_recover(monkeypatch):
    s,now,records=make_service(monkeypatch,np.full((480,640,3),128,np.uint8),BOX)
    assert s.scan()==dict(outcome='retry',reason='face_blurred')
    assert now[0]>=101.5 and s.pending is None
    s,now,records=make_service(monkeypatch,scene(),(0,20,600,440))
    assert s.scan()==dict(outcome='retry',reason='face_too_close')
    s,now,records=make_service(monkeypatch,scene(False),BOX)
    snapshot=s.cameras[0].snapshot
    s.cameras[0].snapshot=lambda *a:dict(snapshot(),frame=np.full((480,640,3),128,np.uint8) if now[0]<100.3 else scene(False))
    assert s.scan()['outcome']=='granted'


def make_smile_service(monkeypatch,observe,seconds=3.0,cameras=1):
    """Uncertain liveness, a smile in every face frame, and observe(time, camera) results."""
    from accesscontrol import service as module
    s,now,records=make_service(monkeypatch,scene(False),BOX,'uncertain')
    s.db.settings=lambda:(1,dict(DEFAULT_SETTINGS,scan_timeout_seconds=seconds))
    s.config={'single_camera_test':cameras==1}
    s.cameras=[SimpleNamespace(snapshot=lambda *args,cid=cid,**kwargs:dict(frame=scene(False),device={'id':cid},state='online',timestamp=now[0]))
               for cid in range(1,cameras+1)]
    s.engine.observe=lambda frame,cid,*args:dict(observe(now[0]-100.0,cid),camera_id=cid)
    monkeypatch.setattr(module,'analyze_enrollment_frame',lambda *args:(100.0,40))
    return s,records


STRANGER=dict(result='face',user_id=None,score=20.0,box=BOX)
EMPLOYEE=dict(result='face',user_id=7,status='active',score=95.0,box=BOX)
NO_FACE=dict(result='no_face',face_count=0)


@pytest.mark.parametrize('lost',[NO_FACE,dict(STRANGER,box=(0,20,600,440))])
def test_stranger_losing_face_after_smile_is_denied_without_pin(monkeypatch,lost):
    # Test 7: the frame after "Uśmiechnij się" had no liveness result and raised KeyError.
    s,records=make_smile_service(monkeypatch,lambda t,cid:lost if .4<t<.7 else STRANGER)
    events=[]
    assert s.scan(events.append)==dict(outcome='denied',reason='unknown_person')
    assert events[0][0]=='smile_challenge'
    assert s.pending is None and len(records)==1
    with pytest.raises(ValueError): s.submit_pin('5937')


def test_face_gone_after_smile_ends_with_retry(monkeypatch):
    s,records=make_smile_service(monkeypatch,lambda t,cid:STRANGER if t<.4 else NO_FACE)
    result=s.scan(lambda event:None)
    assert result['outcome']=='retry' and s.pending is None and len(records)==1


def test_second_camera_without_face_does_not_break_smile_challenge(monkeypatch):
    s,records=make_smile_service(monkeypatch,lambda t,cid:STRANGER if cid==1 else NO_FACE,cameras=2)
    assert s.scan(lambda event:None)==dict(outcome='denied',reason='unknown_person')
    assert s.pending is None and len(records)==1


def test_smile_is_not_carried_over_to_a_face_shown_after_a_gap(monkeypatch):
    from accesscontrol import service as module
    s,records=make_smile_service(monkeypatch,lambda t,cid:STRANGER if t<.4 else NO_FACE if t<.7 else EMPLOYEE)
    smiles=iter([40])
    monkeypatch.setattr(module,'analyze_enrollment_frame',lambda *args:(100.0,next(smiles,0)))
    assert s.scan(lambda event:None)==dict(outcome='retry',reason='smile_required')
    assert s.pending is None
