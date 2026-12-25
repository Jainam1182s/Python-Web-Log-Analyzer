"""Stateful checks shared by live, in-memory and indexed scans."""
from collections import OrderedDict, deque
from math import radians, sin, cos, asin, sqrt
from pathlib import Path
from statistics import median
import yaml

POLICY = yaml.safe_load(Path(__file__).with_name("behavior.yaml").read_text("utf8"))
if set(POLICY) != set(range(17,41)) or any(type(x[1]) is not int or x[1]<1 for x in POLICY.values()):
    raise ValueError("Check rule IDs and positive minimums in behavior.yaml")


def distance(a,b):
    x,y = map(radians,map(float,a.split(",")))
    u,v = map(radians,map(float,b.split(",")))
    return 12742*asin(sqrt(min(1,sin((x-u)/2)**2+cos(x)*cos(u)*sin((y-v)/2)**2)))


def baseline(values, factor):
    """Robust high-water mark from the preceding observations."""
    center = median(values)
    mad = median(abs(v-center) for v in values)
    return max(factor*center,center+6*mad)


def inspect_events(rows, minutes=5):
    """Rows must be in stable UTC order. Keep a bounded history per active key."""
    states, best = OrderedDict(), {}
    window = minutes*60
    minimum = {k:v[1] for k,v in POLICY.items()}

    def history(kind,key,seconds=window,capacity=256):
        ident = (kind,key)
        q = states.pop(ident,None)
        if q is None:
            q = deque(maxlen=capacity)
        states[ident] = q
        if len(states)>50000:
            states.popitem(last=False)
        if seconds is not None:
            while q and now-q[0].timestamp.timestamp()>seconds:
                q.popleft()
        return q

    def emit(num,group,seq,score=None,why=""):
        name,limit,priority,technique,advice = POLICY[num]
        entity = getattr(e,group)
        score = len(seq) if score is None else score
        if not entity or score<limit or best.get((name,entity),{}).get("score",0)>=score:
            return
        ips = len({v.ip for v in seq})
        critical = any(v.criticality=="critical" for v in seq)
        points = (70 if priority=="High" else 40) + 10*(ips>1) + 15*critical
        best[name,entity] = dict(rule=name,entity=entity,group=group,priority=priority,events=len(seq),
            start=seq[0].timestamp,end=seq[-1].timestamp,score=score,threshold=limit,ips=ips,
            paths=len({v.url for v in seq if v.url}),sources=", ".join(sorted({v.source for v in seq})),
            technique=technique or "",risk=min(100,points),next_check=advice,
            confidence="Corroborated signals" if num in (18,24,32,33,40) else "Indicator",
            reason=why or name,critical=critical,lines=[v.line for v in seq])

    for e in rows:
        now = e.timestamp.timestamp()
        user,ip,action = e.account,e.ip,e.action
        if e.source=="access":
            q=history(31,ip,1,minimum[31])
            q.append(e)
            if len(q)==minimum[31] and (POLICY[31][0],ip) not in best:
                emit(31,"ip",q,why="Request threshold reached in one second")
            if e.status in (400,401,403,404,405):
                q=history(30,ip)
                q.append(e)
                if len(q)>=minimum[30] and (POLICY[30][0],ip) not in best:
                    emit(30,"ip",q,len({x.url for x in q}),"Distinct rejected paths")
            if e.url.split("/")[1].lower() in ("admin","management","administrator"):
                q=history(32,user or ip)
                if e.status in (401,403):
                    q.append(e)
                elif 200<=e.status<300 and q:
                    emit(32,"account" if user else "ip",[*q,e],len(q),"Denials before a 2xx response")
                    q.clear()
        if e.session_id and e.device:
            q=history(33,e.session_id)
            q.append(e)
            if len({v.ip for v in q})>=2:
                emit(33,"session_id",q,len({v.device for v in q}),"Distinct devices with an IP change")
        if e.source=="waf" and action in ("sqli","xss","traversal","upload"):
            n={"sqli":25,"xss":26,"traversal":27,"upload":28}[action]
            q=history(n,ip)
            q.append(e)
            emit(n,"ip",q,why="Upstream WAF classification only")
        if e.source=="api":
            if action=="invalid_token":
                q=history(35,ip)
                q.append(e)
                emit(35,"ip",q)
            if user and action=="denied" and e.resource:
                q=history(36,user)
                q.append(e)
                emit(36,"account",q,len({v.resource for v in q}),"Distinct denied resources")
            if user:
                bucket=int(now//60)
                counts=history("counts",user,None,60)
                recent=history("current",user,None,minimum[34])
                if not counts or counts[-1][0]!=bucket:
                    counts.append([bucket,0])
                    recent.clear()
                counts[-1][1]+=1
                recent.append(e)
                if len(recent)==minimum[34]:
                    values=[n for b,n in counts if bucket-60<b<bucket]
                    hits=counts[-1][1]
                    if len(values)>=5 and hits==max(minimum[34],int(baseline(values,3))+1):
                        emit(34,"account",recent,hits,why=f"Over 3x active-minute median {median(values):g}. Latest requests shown.")
        if not user:
            continue
        if e.source=="auth":
            if action=="failure":
                q=history(17,e.asset or "")
                q.append(e)
                if e.asset and len(q)>=minimum[17] and len({v.ip for v in q})>=3:
                    emit(17,"asset",q,len({v.account for v in q}),
                         "Distinct accounts across at least three IPs")
                history(18,ip).append(e)
            if action=="mfa":
                q=history(21,user)
                q.append(e)
                emit(21,"account",q)
            if action=="reset":
                history(24,user,window,1).append(e)
            if action!="success":
                continue
            q=history(18,ip)
            if any(v.account==user for v in q):
                emit(18,"ip",[*q,e],len({v.account for v in q}),"Distinct failed accounts before a success")
            q.clear()
            history(21,user).clear()
            q=history(24,user)
            if q and (q[-1].ip!=ip or (q[-1].device and e.device and q[-1].device!=e.device)):
                emit(24,"account",[q[-1],e],1,"Device or address changed after a reset")
            q.clear()
            logins=history("logins",user,None,64)
            if logins:
                prior=logins[-1]
                gap=now-prior.timestamp.timestamp()
                if gap>=86400*minimum[22]:
                    emit(22,"account",[prior,e],int(gap//86400),"Days between observed logins")
                if e.geo and prior.geo and gap>0:
                    km=distance(prior.geo,e.geo)
                    if km>=500:
                        emit(20,"account",[prior,e],int(km*3600/gap),"Implied speed in km/h")
                for n,field in ((19,"country"),(23,"device")):
                    current=getattr(e,field)
                    known=[v for v in logins if getattr(v,field)]
                    if current and (n!=23 or e.privileged) and all(getattr(v,field)!=current for v in known):
                        emit(n,"account",known+[e],len(known),f"New {field} after {len(known)} logins")
                if all(3<abs(e.timestamp.hour-v.timestamp.hour)<21 for v in logins):
                    emit(39,"account",[*logins,e],len(logins),"More than three hours outside prior UTC hours")
            logins.append(e)
            history(40,user).clear()
            history(40,user).append(e)
        if e.source in ("api","cloud","access"):
            if action=="sensitive_read":
                q=history(29,user)
                q.append(e)
                emit(29,"account",q)
            if action=="download" or (e.source=="access" and 200<=e.status<300 and e.size):
                q=history(37,user,None,32)
                if len(q)>=5 and e.size>baseline([v.size for v in q],5):
                    emit(37,"account",[*q,e],e.size,f"Bytes above baseline {baseline([v.size for v in q],5):g}")
                q.append(e)
            if action=="export":
                emit(38,"account",[e],e.records,"Exported records")
            if action in ("sensitive_read","role_change","export"):
                q=history(40,user)
                if q and q[0].action=="success":
                    q.append(e)
                    emit(40,"account",q,len({v.action for v in q})-1,"Distinct sensitive actions after login")
    return list(best.values())
