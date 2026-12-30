"""The two variants of the final Appendix B.1 row, at ASOR defaults, outside the HTTP schema."""
import json
from replay import HERE, ROOT, evaluate, require

data=json.loads((HERE/'inputs.json').read_bytes())
rows=[]
for case in data['cases']:
    if case['case'] not in ('R01','R03'):
        continue
    # Same signed material. Remove the profile age policy for ASOR-only evaluation.
    f=json.loads((ROOT/case['fixture']).read_bytes())
    f.pop('expected')
    f['trust_anchors']['max_status_age_secs']=None
    r=evaluate(case,data,f)
    r.pop('proposed_profile')
    r['maximum_age']=None
    require(r['step7']=='status_unknown' and r['retrieval_attempts']==1,'B.1 final row')
    rows.append(r)
require(len(rows)==2,'both variants')
print(json.dumps(rows,indent=2))
