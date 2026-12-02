"""Download selected files from a Zenodo record after the user reviews its rights."""
import argparse,hashlib,json,urllib.request
from pathlib import Path

def main():
 p=argparse.ArgumentParser();p.add_argument('--record-id',default='8339691');p.add_argument('--file',action='append',required=True,help='Exact filename from the record; repeat as needed.');p.add_argument('--confirm-rights-reviewed',action='store_true',help='You reviewed the record Rights/License and all source corpus terms.');p.add_argument('--output',default='data/raw/zenodo');a=p.parse_args()
 if not a.confirm_rights_reviewed:raise SystemExit('Review the current record Rights/License and underlying source terms first, then pass --confirm-rights-reviewed.')
 api=f'https://zenodo.org/api/records/{a.record_id}'
 with urllib.request.urlopen(api,timeout=30) as response:record=json.load(response)
 files={x['key']:x for x in record.get('files',[])}; out=Path(a.output)/str(a.record_id);out.mkdir(parents=True,exist_ok=True)
 for name in a.file:
  if name not in files:raise SystemExit(f'File not found in record: {name}')
  item=files[name]; url=item['links'].get('self') or item['links'].get('content')
  dest=out/name; digest=hashlib.md5();sha=hashlib.sha256()
  with urllib.request.urlopen(url,timeout=60) as src,open(dest,'wb') as dst:
   while chunk:=src.read(1024*1024):dst.write(chunk);digest.update(chunk);sha.update(chunk)
  expected=item.get('checksum','').split(':')[-1]
  if expected and digest.hexdigest().lower()!=expected.lower():dest.unlink(missing_ok=True);raise SystemExit(f'Checksum mismatch for {name}; deleted incomplete file.')
  print(f'Downloaded and MD5-verified: {dest} | SHA256={sha.hexdigest()}')
 print('Record:',record.get('metadata',{}).get('title'));print('Record license field:',record.get('metadata',{}).get('license'))
 print('Keep this data out of Git; inspect personal data and labels before training.')
if __name__=='__main__':main()
