"""Compare offline output. Paths and fixture IDs are relative to conformance/."""
import json
import sys
from pathlib import Path
from jsonschema import Draft202012Validator
from replay import ROOT, HERE, require

def load(p):
    return json.loads(p.read_bytes())

def main():
    cases=load(HERE/'inputs.json')
    oracle=load(HERE/'expected.json')
    schema=load(ROOT/'schema/fixture.schema.json')
    Draft202012Validator.check_schema(schema)
    validator=Draft202012Validator(schema)
    all_ids=set()
    for files in [ROOT/'fixtures', HERE/'fixtures']:
        for path in sorted(files.rglob('*.json')):
            obj=load(path)
            validator.validate(obj)
            i=obj['id']
            require(i not in all_ids and path.name.startswith(i+'-'), 'duplicate or unbound ID '+i)
            all_ids.add(i)
    rows={c['case']:c for c in cases['cases']}
    require(len(rows)==len(cases['cases'])==len(oracle) and set(rows)==set(oracle),'case set')
    fixtures=set()
    for case,c in rows.items():
        f=load(ROOT/c['fixture'])
        require(f['id']==oracle[case]['fixture_id'] and f['id'] not in fixtures,case+' link')
        fixtures.add(f['id'])
        require(f['expected']==oracle[case]['profile_expected'],case+' profile expectation')
        latest=max(e.get('resolved_at',e['at']) for e in c['events'] if e['op'] in ('observe','enroll'))
        require(cases['policy']['epoch_unix']+latest==f['status_list']['resolved_at_unix'],case+' resolution summary')
        require(f['status_list']['endpoint_reachable'] and not f['status_list']['refresh_available'],case+' retrieval model')
    print('Schema, names and unique IDs:',len(all_ids),'including',len(rows),'linked status fixtures')
    if len(sys.argv)==1:
        return
    results=load(Path(sys.argv[1]))
    actual={r['case']:r for r in results}
    require(len(actual)==len(results)==len({r['proof_id'] for r in results}) and set(actual)==set(rows),'result set or proofs')
    for case,res in actual.items():
        exp=oracle[case]
        for field in ['step7','diagnostic','retrieval_attempts']:
            require(res[field]==exp[field],case+' '+field)
        require(res['proposed_profile']==[exp['profile_expected'][k] for k in ('decision','http_status','outcome_class','reason_code')],case+' mapping')
        require(res['http_executed'] is False and res['receiver_observation']=='unverified',case+' scope')
        restarted=any(e['op']=='restart' for e in rows[case]['events'])
        prior=res['previous_process']
        require(restarted==(prior is not None),case+' restart')
        if restarted:
            require(prior['pid']!=res['pid'] and prior['cache_unchanged'],case+' process transition')
    r2,r3=actual['R02'],actual['R03']
    for field in ('cache_sha256','record_sha256'):
        require(r2['previous_process'][field]==r3['previous_process'][field],'restart pair input')
    require(r2['record_complete'] and not r3['record_complete'] and r2['ordering_iat']==200,'record distinction')
    require(actual['R00']['previous_process']['discarded_iats']==[],'explicit empty record')
    for case in ['R04+','R04-','R02','R03']:
        require(actual[case]['candidates']['A']['cache_age']==210,case+' original retrieval')
    require('superseded' in actual['S300']['candidates']['A']['exclusions'] and actual['S300']['candidates']['B']['exclusions']==['exp'],'isolate expiry')
    print('Matched Step 7, diagnostic, attempt count and proposed decision/status/class/reason:',len(results))
    print('HTTP, downstream effects and receiver coverage: not measured')

if __name__=='__main__':
    main()
