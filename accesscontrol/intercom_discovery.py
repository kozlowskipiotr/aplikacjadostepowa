"""LAN discovery: authenticate replies with the existing pairing code."""
import hashlib
import hmac
import json
import secrets
import socket
import time

PROTOCOL='FaceAccessControl-LAN-1'


def signature(token,kind,nonce,port):
    """HMAC-SHA256 of a discovery message, keyed with the pairing code."""
    return hmac.new(token.encode(),f'{PROTOCOL}|{kind}|{nonce}|{port}'.encode(),hashlib.sha256).hexdigest()


def packet(token,kind,nonce,port):
    """Build a signed 'probe' or 'reply' datagram."""
    return json.dumps(dict(protocol=PROTOCOL,kind=kind,nonce=nonce,port=port,
                           signature=signature(token,kind,nonce,port))).encode()


def verified(data,token,kind,port,nonce=None):
    """Return the nonce of a correctly signed datagram, otherwise None.

    Passing nonce additionally requires the reply to match that particular probe.
    """
    try:
        msg=json.loads(data)
        if not isinstance(msg,dict) or msg.get('protocol')!=PROTOCOL or msg.get('kind')!=kind or msg.get('port')!=port:return None
        value=msg.get('nonce')
        if not isinstance(value,str) or len(value)!=32 or (nonce is not None and value!=nonce):return None
        proof=msg.get('signature')
        if not isinstance(proof,str) or not hmac.compare_digest(proof,signature(token,kind,value,port)):return None
        return value
    except (ValueError,TypeError,UnicodeError):return None


def serve_discovery(port,token,stop_event,notify):
    """Controller side: answer valid probes until stop_event is set."""
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.bind(('',port))
            sock.settimeout(.3)
            while not stop_event.is_set():
                try:data,address=sock.recvfrom(4096)
                except socket.timeout:continue
                nonce=verified(data,token,'probe',port)
                if nonce:sock.sendto(packet(token,'reply',nonce,port),address)
    except OSError as exc:
        if not stop_event.is_set():notify('status','Wykrywanie LAN niedostępne: '+str(exc))


def _default_targets():
    """Broadcast addresses to probe.

    Assumes /24 networks when deriving a subnet broadcast from a local address.
    """
    targets={'255.255.255.255','127.0.0.1'}
    try:
        addresses={item[4][0] for item in socket.getaddrinfo(socket.gethostname(),None,socket.AF_INET)}
        for address in addresses:
            parts=address.split('.')
            if len(parts)==4 and all(part.isdigit() for part in parts):
                targets.add('.'.join(parts[:3]+['255']))
    except OSError:
        pass
    return tuple(sorted(targets))


def discover(port,token,stop_event,timeout=2,targets=None):
    """Reception side: return the IP address of the first controller that answers.

    Probes are repeated every 0.5 s. Raises ConnectionError after the timeout.
    """
    targets=_default_targets() if targets is None else targets
    nonce=secrets.token_hex(16)
    deadline=time.monotonic()+timeout
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1)
        sock.bind(('',0))
        sock.settimeout(.2)
        request=packet(token,'probe',nonce,port)
        next_probe=0
        while time.monotonic()<deadline and not stop_event.is_set():
            if time.monotonic()>=next_probe:
                for target in targets:
                    try:sock.sendto(request,(target,port))
                    except OSError:pass
                next_probe=time.monotonic()+.5
            try:data,address=sock.recvfrom(4096)
            except socket.timeout:continue
            if verified(data,token,'reply',port,nonce):return address[0]
    raise ConnectionError('Nie znaleziono manipulatora. Sprawdź wspólny kod, sieć i port UDP '+str(port)+'.')
