"""Offline fixture evaluator for the supplied one-list cases. No network or HTTP.
Fixture trust and policy are test inputs. This is not a general JWT or ASOR verifier.
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

def require(cond, why):
    if not cond:
        raise ValueError(why)

def canon(x):
    # Only ASCII and small integer values occur in this corpus.
    return json.dumps(x,sort_keys=True,separators=(',',':')).encode('ascii')

def unpack(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))

def h64(b):
    return base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b'=').decode()

def verify(jws, key, typ):
    a,b,c = jws.split('.')
    head = json.loads(unpack(a))
    obj = json.loads(unpack(b))
    require((head['alg'],head['typ']) == ('ES256',typ), 'header mismatch')
    require((key['kty'],key['crv']) == ('EC','P-256'), 'unexpected key')
    if 'kid' in key:
        require(key['kid'] == head['kid'], 'key reference')
    require(canon(head)==unpack(a) and canon(obj)==unpack(b),'fixture serialization')
    x,y = (int.from_bytes(unpack(key[i]),'big') for i in ('x','y'))
    k = ec.EllipticCurvePublicNumbers(x,y,ec.SECP256R1()).public_key()
    raw = unpack(c)
    require(len(raw)==64,'invalid ES256 length')
    sig = utils.encode_dss_signature(int.from_bytes(raw[:32],'big'),int.from_bytes(raw[32:],'big'))
    k.verify(sig,(a+'.'+b).encode(),ec.ECDSA(hashes.SHA256()))
    return obj

def binding(f,p):
    keys = f['trust_anchors']
    require(len(f['grant_chain'])==1,'single affected grant only')
    dt = f['grant_chain'][0]
    req = f['request']
    hdr = req['headers']
    issuer = keys['tda_jwks']['keys'][0]
    g = verify(dt['token'],issuer,'at+jwt')
    require(g==dt['decoded_claims'] and g['iss']==p['grant_issuer']==issuer['iss'],'DT')
    require(g['status']['status_list']=={'uri':p['list_uri'],'idx':p['index']},'reference')
    require(g['aud']==keys['target_audience']==req['uri'] and g['nbf']<=f['now_unix']<g['exp'],'aud/time')
    require(hdr['Authorization']=='DPoP '+dt['token'],'grant header')
    holder = json.loads(unpack(hdr['DPoP'].split('.')[0]))['jwk']
    proof = verify(hdr['DPoP'],holder,'dpop+jwt')
    require(proof['ath']==h64(dt['token'].encode()) and g['cnf']['jkt']==h64(canon(holder)),'grant binding')
    require(proof['htu']==req['uri'] and proof['htm']==req['method'] and proof['iat']==f['now_unix'],'proof binding')
    require(len({k['x'] for k in (issuer,holder,p['status_key'])})==3,'separate test keys')
    require(req['body']['tool'] in g['authorization_details'][0]['scopes'],'scope')
    return proof['jti']

def read_list(s,p):
    t = verify(s,p['status_key'],'statuslist+jwt')
    require(t['iss']==p['status_issuer'] and t['sub']==p['list_uri'],'unauthorized scope')
    require(type(t['iat']) is int and type(t['exp']) is int,'expected signed times')
    bits=t['status_list']['bits']
    raw=zlib.decompress(unpack(t['status_list']['lst']))
    require(bits==2 and p['index']==0 and len(raw)==1,'scope of these list fixtures')
    return t,raw[0]&3

def diagnose(state,p,now,maximum):
    trace={}
    epoch=p['epoch_unix']
    history=state['record']
    ordered=[]
    for name,held in state['held'].items():
        t,value=read_list(held['raw'],p)
        i=t['iat']
        row=dict(iat=i-epoch,age=now-i,cache_age=now-held['resolved'],exp=t['exp']-epoch,
                 ttl=t.get('ttl'),entry=value,exclusions=[])
        trace[name]=row
        if history is None:
            row['exclusions'].append('record_missing')
            continue
        if i>now+p['status_clock_tolerance_secs']:
            row['exclusions'].append('future')
            continue
        ordered.append(i)
        # Reuse and current value are evaluated separately from precedence.
        if now>=t['exp']:
            row['exclusions'].append('exp')
        if maximum is not None and not (0 <= now - i < maximum):
            row['exclusions'].append('age')
        ttl=t.get('ttl',p['cache_reuse_without_ttl_secs'])
        if ttl is None or now>=held['resolved']+ttl:
            row['exclusions'].append('reuse')
    for item in history or []:
        if item['issuer']==p['status_issuer'] and item['uri']==p['list_uri'] and item['iat']<=now+p['status_clock_tolerance_secs']:
            ordered.append(item['iat'])
    floor=max(ordered,default=None)
    for name,row in trace.items():
        if floor is not None and row['iat']+epoch<floor:
            row['exclusions'].append('superseded')
    usable=[k for k,v in trace.items() if not v['exclusions']]
    chosen=None
    if usable:
        require(len(usable)==1,'no equal-iat arbitration in this subset')
        chosen=usable[0]
        diag={0:'VALID',1:'INVALID',2:'SUSPENDED'}[trace[chosen]['entry']]
        step='pass' if diag=='VALID' else 'revoked'
    else:
        failed={x for row in trace.values() for x in row['exclusions']}
        if 'record_missing' in failed:
            diag='record_missing'
        elif 'superseded' in failed:
            diag='expired_successor' if 'exp' in failed else 'superseded'
        else:
            diag=next(x for x in ('age','exp','reuse','future') if x in failed)
        step='status_unknown'
    return dict(step7=step,selected=chosen,diagnostic=diag,candidates=trace,
                ordering_iat=None if floor is None else floor-epoch,record_complete=history is not None)

def phase(job):
    p=job['policy']
    epoch=p['epoch_unix']
    directory=Path(job['directory'])
    cache=directory/'cache.json'
    checkpoint=directory/'record.json'
    if job['resume']:
        state=dict(held=json.loads(cache.read_bytes()),record=json.loads(checkpoint.read_bytes()) if checkpoint.exists() else None)
    else:
        state=dict(held={},record=[])
    for e in job['events']:
        when=epoch+e['at']
        kind=e['op']
        if kind in ('observe','enroll'):
            if kind=='enroll':
                require(p['bootstrap_from_trusted_cache'] and e['trusted_first_use'] and e['source']=='trusted-resolver','bootstrap')
                state['record']=e['discard_record']
            t,_=read_list(e['raw'],p)
            resolved=epoch+e.get('resolved_at',e['at'])
            require(resolved<=when and t['iat']<=resolved,'input chronology')
            state['held'][e['name']]=dict(raw=e['raw'],resolved=resolved)
        elif kind=='discard':
            gone=state['held'].pop(e['name'])
            t,_=read_list(gone['raw'],p)
            state['record'].append(dict(issuer=t['iss'],uri=t['sub'],iat=t['iat']))
        elif kind=='check':
            result=diagnose(state,p,when,job['maximum'])
            result.update(retrieval_attempts=0,retrieval='unneeded',pid=os.getpid())
            if result['selected'] is None:
                # Deterministic resolver double. No socket and no time advance.
                require(e['if_needed']==dict(response='failed_no_replacement',by=e['at'],endpoint_reachable=True),'unsupported retrieval')
                result.update(retrieval_attempts=1,retrieval=e['if_needed']['response'])
            return result
        else:
            raise ValueError('unknown phase operation')
    cache.write_bytes(canon(state['held']))
    checkpoint.write_bytes(canon(state['record']))
    return dict(pid=os.getpid(),discarded_iats=[r['iat']-epoch for r in state['record']],
                held=sorted(state['held']),cache_sha256=hashlib.sha256(cache.read_bytes()).hexdigest(),
                record_sha256=hashlib.sha256(checkpoint.read_bytes()).hexdigest())

def run_phase(job):
    child=subprocess.run([sys.executable,'-B',str(Path(__file__).resolve()),'--phase'],input=canon(job),
                         capture_output=True,timeout=15)
    require(child.returncode==0,child.stderr.decode())
    return json.loads(child.stdout)

def project(row):
    # Proposed profile projection on a single affected hop. No HTTP request is made.
    step=row['step7']
    if step=='pass':
        return ['ALLOW',200,'allow',None]
    if step=='revoked':
        return ['DENY',401,'policy','revoked']
    reason='revocation_stale' if row['diagnostic'] in ('age','exp','reuse') else 'status_unknown'
    return ['FAIL_CLOSED',503,'availability',reason]

def evaluate(case,data,f):
    policy=data['policy']
    proof=binding(f,policy)
    ev=[dict(e) for e in case['events']]
    require(ev[-1]['op']=='check' and ev[-1]['at']+policy['epoch_unix']==f['now_unix'],'wrong decision clock')
    require(sorted(e['at'] for e in ev)==[e['at'] for e in ev],'out of order')
    for event in ev:
        if 'jws' in event:
            event['raw']=data['lists'][event.pop('jws')]
    restart=[i for i,e in enumerate(ev) if e['op']=='restart']
    prior=None
    with tempfile.TemporaryDirectory() as tmp:
        job=dict(directory=tmp,policy=policy,maximum=f['trust_anchors']['max_status_age_secs'])
        if restart:
            j,=restart
            prior=run_phase(dict(job,events=ev[:j],resume=False))
            mode=ev[j]['checkpoint']
            require(mode in ('missing','intact'),'unknown restart')
            record=Path(tmp)/'record.json'
            if mode=='missing':
                record.unlink() # Only this trial's temporary order record.
            prior['record_present_at_resume']=record.exists()
            prior['cache_unchanged']=hashlib.sha256((Path(tmp)/'cache.json').read_bytes()).hexdigest()==prior['cache_sha256']
            require(prior['cache_unchanged'],'cache modified')
            ev=ev[j+1:]
        # No original observation stream, answer key, case ID or prior discarded token goes to the resumed process.
        result=run_phase(dict(job,events=ev,resume=bool(restart)))
    return dict(case=case['case'],proof_id=proof,previous_process=prior,**result,
                proposed_profile=project(result),http_executed=False,receiver_observation='unverified')

def main():
    data=json.loads((HERE/'inputs.json').read_text())
    results=[]
    for case in data['cases']:
        f=json.loads((ROOT/case['fixture']).read_text())
        f.pop('expected')
        results.append(evaluate(case,data,f))
    print(json.dumps(results,indent=2))

if __name__=='__main__':
    if sys.argv[1:]==['--phase']:
        print(json.dumps(phase(json.load(sys.stdin))))
    else:
        main()
