import argparse,json
from emailguardian.model_registry import register,promote,status
p=argparse.ArgumentParser();p.add_argument('action',choices=['register','promote','status']);p.add_argument('--name',default='email-threat-ml');p.add_argument('--artifact');p.add_argument('--metrics');p.add_argument('--version');p.add_argument('--approved-by');a=p.parse_args()
if a.action=='register':print(json.dumps(register(a.name,a.artifact,a.metrics),indent=2))
elif a.action=='promote':print(json.dumps(promote(a.name,a.version,a.approved_by),indent=2))
else:print(json.dumps(status(),indent=2))
