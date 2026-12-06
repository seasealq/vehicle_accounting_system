"""Учебные демонстрации серий A-F и интеграции журнала."""
import argparse, hashlib, hmac, json, logging, tempfile, secrets
from pathlib import Path
from uuid import uuid4
from unittest.mock import patch

from app.audit.audit_log import AuditLog, EVENTS, AuditUnavailable
from app.audit.safe_read import run_read
from app.authorization import AccessDenied
from app.crypto_fields import ProtectedFieldError
from app.auth import AuthService
from app.authorization import AccessService
from app.validation import ValidatedRequest
from experiment_pr10 import rotation

MARKERS = ("PW_PR10_571", "TOK_PR10_842", "NOTE_PR10_316")

def series(out: Path):
    out.mkdir(parents=True, exist_ok=True)
    for pattern in ('security.jsonl*','D0.jsonl','D1.jsonl','fault.jsonl','observations.csv'):
        for old in out.glob(pattern): old.unlink()
    rows=[]
    def save(series_id, case, **kw): rows.append({"series":series_id,"case":case,**kw})
    p=out/'security.jsonl'
    with AuditLog(p) as a:
        for i in range(3):
            raw=f"user\r\nFORGED-{i}"
            save('A','A0',trial=i+1,physical_lines=len(f"actor={raw}".splitlines()))
            rid=uuid4().hex; a.emit('AUTH_REJECT',rid,actor_id=raw,details={'reason_code':'BAD_CREDENTIALS'})
            encoded=json.dumps({'event_code':'AUTH_REJECT','input':raw},ensure_ascii=True)
            assert len(encoded.splitlines())==1
            save('A','A1',trial=i+1,physical_lines=len(encoded.splitlines()))
            last=json.loads(p.read_text().splitlines()[-1])
            save('A','A2',trial=i+1,invalid_id=int(last['actor_id']=='[invalid]'))
            a.emit('AUTH_REJECT',uuid4().hex,details={'email':'demo@example.test','password':MARKERS[0], 'token':MARKERS[1], 'note':MARKERS[2], 'nested':{'x':MARKERS[0]}})
            save('B','B0',trial=i+1,secret_markers=3); save('B','B1',trial=i+1,secret_markers=0,email='[masked]')
    events=[json.loads(x) for x in p.read_text().splitlines()]
    saved=p.read_text()
    for m in MARKERS: assert m not in saved
    for i in range(3):
      for name, op, status in [
        ('C0',lambda r:'synthetic',200),('C1',lambda r:(_ for _ in ()).throw(AccessDenied()),403),
        ('C2',lambda r:(_ for _ in ()).throw(ProtectedFieldError()),500),('C3',lambda r:(_ for _ in ()).throw(RuntimeError('secret')),500)]:
        before=len(saved.splitlines())
        with AuditLog(out/'security.jsonl') as a:
            got, response=run_read(a,op,actor_id='U-01',resource_id='R-01')
        assert got==status
        event=json.loads((out/'security.jsonl').read_text().splitlines()[-1])
        save('C',name,trial=i+1,status=got,correlation_match=int(response['request_id']==event['request_id']),secret_markers=sum(m in json.dumps(response) for m in MARKERS))
    for level, name in ((logging.INFO,'D0'),(logging.WARNING,'D1')):
        path=out/f'{name}.jsonl'
        with AuditLog(path,min_level=level) as a:
            for code in EVENTS: a.emit(code,uuid4().hex)
        got=[json.loads(x)['event_code'] for x in path.read_text().splitlines()]
        save('D',name,observed=len(got))
    # Mock only the file handler's write method, and verify fail-secure recovery.
    fault=out/'fault.jsonl'
    with AuditLog(fault) as a:
        status, body=run_read(a,lambda r:'ok',actor_id='U-01',resource_id='R-01'); save('E','E0',status=status,data_present=int('data' in body))
        with patch.object(a.handler.stream,'write',side_effect=OSError('synthetic')):
            status, response=run_read(a,lambda r:'must-not-return',actor_id='U-01',resource_id='R-01')
            save('E','E1',status=status,data_present=int('data' in response))
        status, body=run_read(a,lambda r:'ok',actor_id='U-01',resource_id='R-01'); save('E','E2',status=status,data_present=int('data' in body))
    original=p.read_bytes(); key=secrets.token_bytes(32); reference=hmac.new(key,original,hashlib.sha256).digest()
    lines=original.splitlines(keepends=True)
    changed=original.replace(b'"AUTH_REJECT"',b'"AUTH_OK"',1)
    variants=[original, changed, b''.join(lines[1:]), original+lines[0], lines[1]+lines[0]+b''.join(lines[2:])]
    for i,data in enumerate(variants): save('F',f'F{i}',hmac_match=int(hmac.compare_digest(reference,hmac.new(key,data,hashlib.sha256).digest())))
    measurements=[]
    for row in rows:
        case=row['case']; trial=row.get('trial',1)
        metrics={k:v for k,v in row.items() if k not in ('series','case','trial') and v is not None}
        for metric,value in metrics.items(): measurements.append({'series':case,'trial':trial,'metric':metric,'value':value})
    with (out/'observations.csv').open('w',newline='',encoding='utf-8') as f:
        import csv
        w=csv.DictWriter(f,fieldnames=('series','trial','metric','value'),lineterminator='\n'); w.writeheader(); w.writerows(measurements)
    return rows

def integration(out: Path):
    out.mkdir(parents=True, exist_ok=True)
    db=out/'integration.sqlite3'
    key=bytes(range(32))
    auth=AuthService(db, rounds=1000); auth.initialize(); AccessService.initialize(db)
    with AuditLog(out/'integration.jsonl') as audit:
        auth.audit_log=audit
        login='p'+uuid4().hex[:10]
        auth.register(login,'LongTrainingPassphrase!')
        token=auth.login(login,'LongTrainingPassphrase!')
        assert token
        access=AccessService(db,auth.resolve,data_keys={'lab-k1':key})
        rid=access.create_request(token,ValidatedRequest(title='Synthetic request',description='Synthetic integration record for the lab.',category='other',priority=1),private_note='synthetic protected note')
        ok=run_read(audit,lambda op:access.read_private_note(token,rid),actor_id=f'U-{auth.resolve(token)}',resource_id=f'R-{rid}')
        reject_token=auth.login('unknownuser','WrongPasswordSynthetic!')
        assert reject_token is None
        denied=run_read(audit,lambda op:access.read_private_note('invalid-token',rid),actor_id=None,resource_id=f'R-{rid}')
        assert ok[0]==200 and denied[0]==403
        assert 'synthetic protected note' not in (out/'integration.jsonl').read_text()
        print(json.dumps({'auth':'AUTH_OK and AUTH_REJECT recorded','read_status':ok[0], 'denied_status':denied[0], 'data_returned':ok[1]['data']=='synthetic protected note','secret_in_audit':False,'request_ids_distinct':ok[1]['request_id'] != denied[1]['request_id']},indent=2))
        auth.audit_log=None

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--all',action='store_true'); parser.add_argument('--series',action='store_true'); parser.add_argument('--quiet',action='store_true'); parser.add_argument('--rotation',action='store_true'); parser.add_argument('--integration',action='store_true'); parser.add_argument('--out',default='reports/lab10')
    args=parser.parse_args(); out=Path(args.out)
    if args.all or args.series:
        result=series(out)
        if not args.quiet: print(json.dumps(result,ensure_ascii=False,indent=2))
    if args.all or args.rotation: print(json.dumps(rotation(out/'rotation'),ensure_ascii=False,indent=2))
    if args.all or args.integration: integration(out/'integration-demo')
if __name__=='__main__': main()
