"""Volatile demonstration backend. It never opens SQL, keyring or a data file.

The same ResilientDatabase, AccessService and decision rules are used for real
camera scans. Both the simulated server and simulated card live only in RAM.
"""
import base64
import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import uuid
from .availability import available, key as availability_key, validate_policy
from .config import DEFAULT_SETTINGS, PERMISSIONS, effective_settings
from .database import Database
from .demo_roles import SECURITY_ALERTS, SERVICE_EVENTS
from .face_conflicts import check_face_conflicts, name_key
from .pin_guard import PinGuard
from .resilient import ResilientDatabase, utcnow
from .rules import HASHER, validate_pin, verify_pin, validate_settings
from .sd_card import CardError, CardFull
from .service_access import expanded_alert
from .zones import ZONES, validate_zone_name
import numpy as np


# Deep copy, so callers can never modify the stored data.
def clone(value): return copy.deepcopy(value)


class MemoryGuardStore:
    """PIN guard state kept only in memory; replaces PinGuardStore in the demo."""
    # No failures and no block at the start.
    def __init__(self): self.state=dict(failures=[],blocked_until=0.0,last_seen=0.0)
    # Same contract as PinGuardStore.read().
    def read(self): return clone(self.state)
    # Same contract as PinGuardStore.write().
    def write(self,state): self.state=clone(state)


class MemoryCard:
    """Independent RAM-only copy; preserve the offline/full/failure simulations."""
    root=Path('RAM-demo')
    cipher=None
    def __init__(self,capacity=64*1024*1024):
        """Create an empty card of the given capacity in bytes."""
        self.capacity=capacity; self.failed=False; self.full=False
        self.snapshot=None; self.journal={}
    def _ready(self):
        """Raise CardError when a card failure is simulated."""
        if self.failed: raise CardError('Karta SD RAM niedostępna (symulacja).')
    def used(self):
        """Return the approximate size of stored data in bytes."""
        return len(json.dumps([self.snapshot,self.journal],default=str).encode())
    def status(self):
        """Return usage in the same form as VirtualSD.status()."""
        self._ready(); used=self.capacity if self.full else self.used()
        return dict(used=used,capacity=self.capacity,percent=min(100,100*used/self.capacity),free=max(0,self.capacity-used))
    def cleanup(self,needed=0):
        """Delete synchronized records while usage is 90% or more; return the count."""
        self._ready(); count=0
        if self.full:return 0
        for rid,row in list(self.journal.items()):
            if self.used()+needed<self.capacity*.9: break
            if row.get('synced'):
                del self.journal[rid]; count+=1
        return count
    def _write(self,value):
        """Check that a value would fit; the caller stores it."""
        self._ready(); needed=len(json.dumps(value,default=str).encode()); self.cleanup(needed)
        if self.full or self.used()+needed>self.capacity: raise CardFull('Karta SD RAM pełna (symulacja).')
    # Store the copy of users.
    def save_users(self,snapshot): self._write(snapshot); self.snapshot=clone(snapshot)
    def load_users(self):
        """Return the stored copy of users."""
        self._ready()
        if self.snapshot is None: raise CardError('Brak kopii demo.')
        return clone(self.snapshot)
    def records(self,pending_only=False):
        """Return all records, or only those not yet synchronized."""
        self._ready(); return clone([r for r in self.journal.values() if not pending_only or not r.get('synced')])
    def write_record(self,record,synced=False):
        """Store a record under its UUID."""
        self._write(record); self.journal[record['id']]=dict(clone(record),synced=synced)
    def acknowledge(self,record):
        """Mark a record as synchronized."""
        self._ready()
        if record['id'] in self.journal: self.journal[record['id']]=dict(clone(record),synced=True)
    def check_write(self):
        """Check that writing works and return the card status."""
        self._write({}); return self.status()


class MemorySQL:
    """In-memory implementation of the storage interface used by the desktop."""
    def __init__(self,config):
        """Create built-in roles, operators and zones; there are no people yet."""
        self.config=dict(config); self.capture_security_photo=None
        self.sequence=0; self.journal={}; self.event_rows=[]; self.acks={}
        self.controller=str(uuid.UUID(str(config['controller_id'])))
        self.data=dict(revision=1,settings=dict(DEFAULT_SETTINGS),users=[],templates=[],zones=[dict(id=z,name=n) for z,n in ZONES.items()],
                       user_zones=[],controller_zones=[dict(controller_id=self.controller,zone_id=1)],
                       availability={},operators=[],permissions=[],roles=[],role_codes=[],cameras=[],recent_pin=[])
        builtin=[('Administrator',set(PERMISSIONS)),('Reception',{'reception.control'}),
                 ('Service',{'service.mode'}),('Security',{'history.view','security.alerts'}),('Viewer',{'history.view'})]
        for name,codes in builtin:
            rid=self.new_id(); oid=self.new_id()
            self.data['roles'].append(dict(id=rid,name=name,is_builtin=True))
            self.data['role_codes'].extend(dict(role_id=rid,code=c) for c in sorted(codes))
            self.data['operators'].append(dict(id=oid,login=name.lower(),display_name=name,role_id=rid,role_name=name))
        self._permissions()
    # Next identifier, shared by all tables.
    def new_id(self): self.sequence+=1; return self.sequence
    def _permissions(self):
        """Rebuild operator permissions after a change of roles or operators."""
        self.data['permissions']=[dict(operator_id=o['id'],code=c['code']) for o in self.data['operators'] for c in self.data['role_codes'] if c['role_id']==o['role_id']]
    def authorize(self,op,code):
        """Raise PermissionError unless the operator has the permission."""
        if not any(r['operator_id']==op and r['code']==code for r in self.data['permissions']): raise PermissionError('Brak uprawnienia: '+code)
    # There is no schema in memory.
    def ensure_edge_schema(self): pass
    # Same content as Database.offline_snapshot().
    def offline_snapshot(self): return clone(self.data)
    # The demo controller is not monitored.
    def heartbeat(self,*args): pass
    # Same as Database.security_details().
    def security_details(self,details): return expanded_alert(details,bool(self.config.get('extended_security_alerts')),self.capture_security_photo)
    def _event(self,kind,details=None,operator=None,user=None,attempt=None,severity='info',recipients=(),created=None):
        """Add an event to the log and return its id."""
        eid=self.new_id()
        self.event_rows.append(dict(id=eid,event_type=kind,details_json=json.dumps(details or {},ensure_ascii=False),operator_id=operator,
            subject_user_id=user,attempt=attempt,severity=severity,recipients=list(recipients),created_at=created or utcnow()))
        return eid
    # Current (revision, settings).
    def settings(self): return self.data['revision'],clone(self.data['settings'])
    def save_settings(self,op,settings):
        """Validate and save settings as a new revision."""
        self.authorize(op,'settings.manage'); settings=effective_settings(settings); validate_settings(settings)
        self.data.update(settings=clone(settings),revision=self.data['revision']+1); self._event('settings_changed',operator=op)
    def _person(self,uid):
        """Return a person's record or raise ValueError."""
        user=next((u for u in self.data['users'] if u['id']==uid and u['status']!='deleted'),None)
        if user is None: raise ValueError('Osoba już nie istnieje.')
        return user
    def _pin(self,pin,uid=None):
        """Check that a PIN is valid and free, and return its hash."""
        validate_pin(pin)
        if any(u['id']!=uid and u.get('pin_verifier') and verify_pin(u['pin_verifier'],pin) for u in self.data['users']):
            raise ValueError('This PIN is already assigned. Choose another code.')
        return HASHER.hash(pin)
    def check_registration_pin(self,op,pin):
        """Check a PIN before enrollment starts."""
        self.authorize(op,'users.create'); self._pin(pin)
    def _conflicts(self,model,embedding,uid,approved,person_name,rename=False):
        """Check a face against other people's templates."""
        templates=[]
        for t in self.data['templates']:
            if t['user_id']==uid or t['model_identifier']!=model:continue
            u=self._person(t['user_id']); templates.append((u['id'],u['first_name'],u['last_name'],base64.b64decode(t['embedding'])))
        return check_face_conflicts(embedding,templates,self.data['settings']['face_grant_threshold'],approved,person_name=person_name,rename=rename)
    def _templates(self,uid,model,embeddings):
        """Replace a person's templates for the given model."""
        self.data['templates']=[t for t in self.data['templates'] if t['user_id']!=uid or t['model_identifier']!=model]
        self.data['templates'].extend(dict(user_id=uid,model_identifier=model,embedding=base64.b64encode(e.astype('<f4').tobytes()).decode(),embedding_dimension=int(e.size),status=self._person(uid)['status']) for e in embeddings)
    def _zones(self,zones):
        """Return sorted unique zone ids, or raise ValueError for an unknown one."""
        selected=set(zones)
        if not selected<={z['id'] for z in self.data['zones']}:raise ValueError('Nieprawidłowa strefa.')
        return sorted(selected)
    def _assign(self,uid,zones):
        """Replace a person's zones."""
        self.data['user_zones']=[z for z in self.data['user_zones'] if z['user_id']!=uid]+[dict(user_id=uid,zone_id=z) for z in zones]
    def save_person(self,op,first,last,status='active',user=None,pin=None,model=None,embedding=None,zones=None,*,approved=()):
        """Create or edit a person; see Database.save_person()."""
        self.authorize(op,'users.create' if user is None else 'users.edit')
        if not first.strip() or not last.strip() or status not in ('active','blocked'):raise ValueError('Niepoprawne dane osoby.')
        if zones is not None: self.authorize(op,'users.zones'); zones=self._zones(zones)
        if user is None:
            if pin is None:raise ValueError('Nowa osoba musi mieć PIN.')
            enc=self._pin(pin); embeddings=Database.validate_embeddings(model,embedding)
            self._conflicts(model,embeddings,None,approved,(first,last))
            user=self.new_id(); row=dict(id=user,pin_verifier=enc,first_name=first.strip(),last_name=last.strip(),status=status)
            self.data['users'].append(row)
            self._templates(user,model,embeddings)
            if zones is None:
                try:self.authorize(op,'users.zones');zones=[1]
                except PermissionError:zones=[]
        else:
            row=self._person(user)
            if name_key(first,last)!=name_key(row['first_name'],row['last_name']):
                for t in self.data['templates']:
                    if t['user_id']==user:self._conflicts(t['model_identifier'],np.frombuffer(base64.b64decode(t['embedding']),dtype='<f4'),user,(),(first,last),rename=True)
            if pin is not None:self.authorize(op,'pins.change'); row['pin_verifier']=self._pin(pin,user)
            row.update(first_name=first.strip(),last_name=last.strip(),status=status)
            for t in self.data['templates']:
                if t['user_id']==user:t['status']=status
        if zones is not None:self._assign(user,zones)
        self._event('person_saved',{'status':status},op,user);return user
    def enroll(self,op,user,model,embedding,*,approved=()):
        """Replace a person's face templates."""
        self.authorize(op,'users.edit'); u=self._person(user)
        batch=Database.validate_embeddings(model,embedding); self._conflicts(model,batch,user,approved,(u['first_name'],u['last_name']))
        self._templates(user,model,batch); self._event('face_enrolled',{'model':model,'template_count':len(batch)},op,user)
    def change_pin(self,op,user,pin):
        """Set a new PIN for a person."""
        self.authorize(op,'pins.change'); self._person(user)['pin_verifier']=self._pin(pin,user); self._event('pin_changed',operator=op,user=user)
    def test_pin(self,op,user,pin):
        """Return True if the PIN belongs to the person."""
        self.authorize(op,'pins.test');return verify_pin(self._person(user)['pin_verifier'],pin)
    def delete_person(self,op,user):
        """Delete a person with templates and zones.

        Unlike in SQL the record is removed completely.
        """
        self.authorize(op,'users.delete'); self._person(user)
        self.data['users']=[u for u in self.data['users'] if u['id']!=user]
        self.data['templates']=[t for t in self.data['templates'] if t['user_id']!=user]; self._assign(user,[])
        self._event('person_deleted',operator=op,user=user)
    def save_user_zones(self,op,user,zones):
        """Replace the set of zones a person may enter."""
        self.authorize(op,'users.zones');self._person(user);self._assign(user,self._zones(zones));self._event('user_zones_changed',operator=op,user=user)
    def create_zone(self,op,name):
        """Add a zone with a unique name and return its id."""
        self.authorize(op,'zones.manage'); name=validate_zone_name(name)
        if any(z['name'].casefold()==name.casefold() for z in self.data['zones']):raise ValueError('Strefa już istnieje.')
        zid=max(z['id'] for z in self.data['zones'])+1; self.data['zones'].append(dict(id=zid,name=name));return zid
    def controllers(self,op):
        """Return the only controller in the demo."""
        self.authorize(op,'controllers.zones');return [dict(controller_id=self.controller,name=self.config.get('controller_name','DEMO'),zone_id=self._zone())]
    # Zone of the demo controller, or None.
    def _zone(self): return next((z['zone_id'] for z in self.data['controller_zones'] if z['controller_id']==self.controller),None)
    def save_controller_zone(self,op,controller_id,zone_id):
        """Assign the demo controller to a zone, or detach it."""
        self.authorize(op,'controllers.zones')
        if availability_key(controller_id)!=self.controller:raise ValueError('Nieznany manipulator.')
        if zone_id is not None:self._zones([zone_id])
        self.data['controller_zones']=[] if zone_id is None else [dict(controller_id=self.controller,zone_id=zone_id)]
        self._event('controller_zone_changed',{'zone_id':zone_id},op)
    def availability_controllers(self,op):
        """Return controllers that can be given a schedule."""
        self.authorize(op,'settings.manage');return [dict(controller_id=self.controller,name='DEMO — manipulator lokalny')]
    # All schedules; requires 'settings.manage'.
    def availability_policies(self,op):self.authorize(op,'settings.manage');return clone(self.data['availability'])
    def save_availability(self,op,controllers,policy):
        """Save or delete a schedule; see Database.save_availability()."""
        self.authorize(op,'settings.manage');targets={availability_key(c) for c in controllers}
        if not targets or not targets<={'*',self.controller} or len(targets)>1:raise ValueError('Nieznany manipulator.')
        clean=validate_policy(policy) if policy is not None else None
        if '*' in targets:self.data['availability'].clear()
        for target in targets:
            self.data['availability'].pop(target,None)
            if clean is not None:self.data['availability'][target]=clone(clean)
        self._event('availability_changed',{'controllers':sorted(targets),'policy':clean},op)
    def save_role(self,op,name,codes,role=None):
        """Create or edit a custom role."""
        self.authorize(op,'roles.manage');codes=set(codes);name=name.strip()
        if not name or not codes<=set(PERMISSIONS) or ('users.zones' in codes and 'users.view' not in codes):raise ValueError('Nieprawidłowa rola.')
        if any(r['name'].casefold()==name.casefold() and r['id']!=role for r in self.data['roles']):raise ValueError('Rola już istnieje.')
        if role is None:role=self.new_id();self.data['roles'].append(dict(id=role,name=name,is_builtin=False))
        else:
            row=next((r for r in self.data['roles'] if r['id']==role and not r['is_builtin']),None)
            if row is None:raise ValueError('Rola jest wbudowana lub nie istnieje.')
            row['name']=name
            for o in self.data['operators']:
                if o['role_id']==role:o['role_name']=name
        self.data['role_codes']=[r for r in self.data['role_codes'] if r['role_id']!=role]+[dict(role_id=role,code=c) for c in sorted(codes)];self._permissions()
        self._event('role_saved',operator=op)
    def delete_role(self,op,role):
        """Delete a custom role that no operator uses."""
        self.authorize(op,'roles.manage')
        if any(o['role_id']==role for o in self.data['operators']) or not any(r['id']==role and not r['is_builtin'] for r in self.data['roles']):raise ValueError('Nie można usunąć roli.')
        self.data['roles']=[r for r in self.data['roles'] if r['id']!=role];self.data['role_codes']=[r for r in self.data['role_codes'] if r['role_id']!=role];self._permissions()
    def save_operator(self,op,login,display,role,target=None):
        """Create or edit an operator, always keeping one Administrator."""
        self.authorize(op,'operators.manage');login=login.strip();display=display.strip()
        selected=next((r for r in self.data['roles'] if r['id']==role),None)
        if not login or not display or selected is None or any(o['login'].casefold()==login.casefold() and o['id']!=target for o in self.data['operators']):raise ValueError('Nieprawidłowy operator.')
        row=next((o for o in self.data['operators'] if o['id']==target),None)
        if target is not None and row is None:raise ValueError('Operator nie istnieje.')
        if row and row['role_name']=='Administrator' and selected['name']!='Administrator' and sum(o['role_name']=='Administrator' for o in self.data['operators'])<=1:raise ValueError('Pozostaw co najmniej jednego administratora.')
        if row is None:row=dict(id=self.new_id());self.data['operators'].append(row)
        row.update(login=login,display_name=display,role_id=role,role_name=selected['name']);self._permissions()
    def register_cameras(self,op,devices):
        """Replace the registered cameras and return them with ids."""
        self.authorize(op,'settings.manage');known={c['device_identifier']:c['id'] for c in self.data['cameras']};output=[]
        for d in devices:
            cid=known.get(d['identifier']) or self.new_id();output.append(dict(d,id=cid))
        self.data['cameras']=[dict(id=d['id'],name=d['name'],device_identifier=d['identifier']) for d in output];return output
    def import_edge_record(self,record,validate_current=False,pin=None,*,event_ids=None):
        """Save a record version once; see Database.import_edge_record()."""
        record=clone(record); rid=record['id'];version=record['version'];old=self.journal.get(rid)
        if old and old['version']>=version:
            if event_ids is not None:event_ids.extend(old['_event_ids'])
            return old.get('decision'),old.get('reason')
        ids=list(old['_event_ids']) if old else []
        if record['type']=='event':
            ids.append(self._event(record['kind'],record.get('details'),severity=record.get('severity','info'),recipients=record.get('recipients',()),created=record['created_at']))
        else:
            outcome,reason=record['decision'],record.get('reason');uid=record.get('user_id');zone=record.get('zone_id')
            if validate_current and outcome in ('pending','granted') and version>0 and not available(self.data['availability'],self.controller):outcome,reason='denied','controller_unavailable'
            if validate_current and uid is not None and outcome in ('pending','granted'):
                u=next((u for u in self.data['users'] if u['id']==uid),None)
                if not u or u['status']!='active':outcome,reason='denied','person_no_longer_active'
                elif pin is not None and not verify_pin(u['pin_verifier'],pin):outcome,reason='denied','invalid_pin'
                else:
                    zone=self._zone()
                    if zone is None or not any(z['user_id']==uid and z['zone_id']==zone for z in self.data['user_zones']):
                        outcome,reason='denied','zone_denied' if zone is not None else 'controller_zone_unknown'
                        if record['method'] in ('face','face_pin'):ids.append(self._event('zone_access_alert',self.security_details({'zone_id':zone,'user_id':uid}),user=uid,attempt=rid,recipients=('security',),severity='warning'))
            record.update(decision=outcome,reason=reason,zone_id=zone)
            if outcome!='pending' and not record.get('finished_at'):record['finished_at']=utcnow()
            for event in record.get('events',[]):
                if old and event['version']<=old['version']:continue
                kind=event['kind'];details=clone(event.get('details',{}));recipients=event.get('recipients',())
                if event['version']==version and kind.startswith('access_') and kind!='access_started':
                    kind='access_'+outcome;details['reason']=reason
                    if outcome!='granted':recipients=()
                ids.append(self._event(kind,details,user=uid,attempt=rid,severity=event.get('severity','info'),recipients=recipients,created=event['created_at']))
        record['_event_ids']=ids;self.journal[rid]=record
        if event_ids is not None:event_ids.extend(ids)
        return record.get('decision'),record.get('reason')
    def history(self,op):
        """Return the last 500 entry attempts."""
        self.authorize(op,'history.view');people={u['id']:u for u in self.data['users']}
        return [dict(id=r['id'],started_at=r['started_at'],first_name=people.get(r.get('user_id'),{}).get('first_name'),last_name=people.get(r.get('user_id'),{}).get('last_name'),method=r['method'],decision=r['decision'],reason_code=r.get('reason'),zone_id=r.get('zone_id')) for r in sorted(self.journal.values(),key=lambda x:x.get('started_at',''),reverse=True) if r['type']=='attempt'][:500]
    def _scope(self,op):
        """Return the event types the operator may see; None means all."""
        try:self.authorize(op,'diagnostics.view');return None
        except PermissionError:self.authorize(op,'service.mode');return SERVICE_EVENTS
    @staticmethod
    def _time(value):
        """Convert a date or ISO text to aware UTC; naive values are taken as UTC."""
        if isinstance(value,str):value=datetime.fromisoformat(value)
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    def event_types(self,op):
        """Return the event types present in the log that the operator may see."""
        scope=self._scope(op);return sorted({r['event_type'] for r in self.event_rows if scope is None or r['event_type'] in scope})
    def events(self,op,since=None,until=None,event_types=None,offset=0,limit=500):
        """Return a page of events; see Database.events()."""
        scope=self._scope(op);out=[]
        for event in reversed(self.event_rows):
            stamp=self._time(event['created_at']);kind=event['event_type']
            if (scope is not None and kind not in scope) or (event_types is not None and kind not in event_types) or (since and stamp<self._time(since)) or (until and stamp>=self._time(until)):continue
            row=clone(event);row.pop('attempt',None);row.pop('operator_id',None)
            if scope is not None:
                row['subject_user_id']=None;details=json.loads(row['details_json']);row['details_json']=json.dumps({k:v for k,v in details.items() if k in ('camera','detail','reason','simulation','observed_at','battery_percent') and type(v) in (str,int,bool)})
            recipients=row.pop('recipients') or [None]
            out.extend(dict(row,recipient_type=r,notification_status='simulated' if r else None) for r in recipients)
        return out[max(0,int(offset)):max(0,int(offset))+min(1000,max(1,int(limit)))]
    def security_alerts(self,op):
        """Return the last 500 alerts sent to security."""
        self.authorize(op,'security.alerts');out=[]
        for row in reversed(self.event_rows):
            if row['event_type'] not in SECURITY_ALERTS or 'security' not in row['recipients']:continue
            detail=json.loads(row['details_json']);record=self.journal.get(row.get('attempt'),{});ack=self.acks.get(row['id'],{})
            out.append(dict(id=row['id'],created_at=row['created_at'],event_type=row['event_type'],zone_id=detail.get('zone_id',record.get('zone_id')),controller_name=detail.get('controller_name','DEMO'),details_json=row['details_json'],acknowledged_at=ack.get('at'),acknowledged_by=ack.get('by')))
        return out[:500]
    def acknowledge_security_alert(self,op,event_id):
        """Record who acknowledged an alert; the first acknowledgement is kept."""
        self.authorize(op,'security.alerts')
        if not any(a['id']==event_id for a in self.security_alerts(op)):raise ValueError('Nieznany alert.')
        self.acks.setdefault(event_id,dict(at=utcnow(),by=next(o['display_name'] for o in self.data['operators'] if o['id']==op)))
    def apply_retention(self,op):
        """Delete attempts and events older than the retention period."""
        self.authorize(op,'settings.manage');now=datetime.now(timezone.utc);year=now.year-self.data['settings']['access_history_retention_years']
        cutoff=now.replace(year=max(1,year),day=min(now.day,28));removed={rid for rid,r in self.journal.items() if r['type']=='attempt' and r.get('finished_at') and self._time(r['finished_at'])<cutoff}
        self.journal={rid:r for rid,r in self.journal.items() if rid not in removed};self.event_rows=[e for e in self.event_rows if e['attempt'] not in removed and self._time(e['created_at'])>=cutoff];return len(removed)


class DemoDatabase(ResilientDatabase):
    """ResilientDatabase working entirely in memory, for the demo mode."""
    is_demo=True
    def __init__(self,config,notify=None):
        """Create memory storage with a random controller id and no simulations."""
        cfg=dict(config,controller_id=str(uuid.uuid4()),controller_name='DEMO — manipulator lokalny',simulate_db_failure=False,simulate_sd_failure=False,simulate_sd_full=False,simulate_controller_offline=False,intercom_mode='off')
        super().__init__(MemorySQL(cfg),cfg,notify,MemoryCard(int(cfg.get('sd_capacity_mb',64))*1024*1024))
        self.pin_guard=PinGuard(MemoryGuardStore())
        self.health()
    def _admin(self,method,*args,**kwargs):
        """Call the memory layer and refresh the copy after every change."""
        with self.lock:
            result=super()._admin(method,*args,**kwargs)
            # In-memory mutations are visible immediately, as after a normal SQL refresh.
            if method in {'save_settings','save_person','enroll','change_pin','delete_person','save_user_zones','create_zone','save_controller_zone','save_availability','save_role','delete_role','save_operator','register_cameras'}:
                self.refresh_source(force=True)
            return result
