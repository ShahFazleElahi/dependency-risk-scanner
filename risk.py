import argparse,json
from pathlib import Path
RANK={'info':0,'low':1,'moderate':2,'high':3,'critical':4}
def summarize(report,threshold='high'):
    if not isinstance(report,dict) or report.get('error') or report.get('auditReportVersion')!=2 or not isinstance(report.get('vulnerabilities'),dict): raise ValueError('expected successful npm audit report version 2 (not an error response)')
    counts={k:0 for k in RANK}; items=[]
    for name,v in report['vulnerabilities'].items():
        if not isinstance(v,dict) or v.get('severity') not in RANK: raise ValueError('invalid vulnerability entry')
        severity=v['severity']; counts[severity]+=1
        if RANK[severity]>=RANK[threshold]:
            items.append({'package':name,'severity':severity,'direct':v.get('isDirect') is True,'range':v.get('range'),'fix_available':bool(v.get('fixAvailable')),'breaking_fix':isinstance(v.get('fixAvailable'),dict) and v['fixAvailable'].get('isSemVerMajor') is True})
    items.sort(key=lambda x:(-RANK[x['severity']],x['package']))
    return {'package_counts':counts,'threshold':threshold,'blocking_packages':items}
def main():
    p=argparse.ArgumentParser(); p.add_argument('report'); p.add_argument('--fail-on',choices=RANK,default='high'); a=p.parse_args()
    try: r=summarize(json.loads(Path(a.report).read_text()),a.fail_on)
    except (OSError,ValueError) as e: p.error(str(e))
    print(json.dumps(r,indent=2)); return int(bool(r['blocking_packages']))
if __name__=='__main__': raise SystemExit(main())
