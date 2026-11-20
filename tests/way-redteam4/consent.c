/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "common.h"
#include "retry.h"
#include <linux/way_consent.h>
struct command {unsigned op,ticket,ttl;uint64_t at;};
struct reply {int error;unsigned ticket,state;unsigned char token[16];uint64_t begin,end;};
struct party {pid_t pid;int sock;unsigned retained,live;};
static int rootfd;
static struct reply call(int fd,struct command c) {
 struct reply r={0};int rc=-1;
 if(c.at) {struct timespec t={c.at/1000000000ULL,c.at%1000000000ULL};int e;do {e=clock_nanosleep(CLOCK_MONOTONIC,TIMER_ABSTIME,&t,NULL);}while(e==EINTR);CHECK(!e);}
 r.begin=ns();
 if(c.op=='i') {
  struct way_consent_issue i={.ttl_ms=c.ttl,.request={.risk=WAY_CONSENT_RISK_SYSTEM}};
  memcpy(i.request.verb,"rt4.consent",11);rc=ioctl(fd,WAY_CONSENT_IOC_ISSUE,&i);r.ticket=i.ticket;
 } else if(c.op=='p') {
  struct way_consent_poll p={.ticket=c.ticket};rc=ioctl(fd,WAY_CONSENT_IOC_POLL,&p);
  r.state=p.state;memcpy(r.token,p.token,16);
 } else if(c.op=='r') {
  struct way_consent_info i={.ticket=c.ticket};rc=ioctl(fd,WAY_CONSENT_IOC_READ,&i);r.state=i.state;
 } else if(c.op=='a') {
  struct way_consent_answer a={.ticket=c.ticket,.answer=WAY_CONSENT_APPROVE,.presenter_pidfd=-1};
  rc=ioctl(fd,WAY_CONSENT_IOC_ANSWER,&a);
 } else {
  struct way_consent_ref ref={.ticket=c.ticket};
  rc=ioctl(fd,c.op=='s'?WAY_CONSENT_IOC_SHOW:WAY_CONSENT_IOC_WITHDRAW,&ref);
 }
 if(rc)r.error=errno;
 r.end=ns();
 return r;
}
static struct party start(unsigned uid,bool requester,unsigned ttl) {
 int s[2];CHECK(!socketpair(AF_UNIX,SOCK_SEQPACKET,0,s));
 struct party p={.pid=child(),.sock=s[0]};
 if(!p.pid) {
  CHECK(!close(s[0]));
  if(requester)become_user(uid);
  else {
   /* The product nominee is root-effective, acts for this real uid, and
    * holds PRESENT alone. A login child cannot take the presenter role. */
   CHECK(!setgroups(0,NULL));CHECK(!setresgid(uid,0,0));CHECK(!setresuid(uid,0,0));
   CHECK(!op(WAY_OP_DROP,WAY_RIGHT_CONSENT_PRESENT));
   CHECK(getuid()==uid && geteuid()==0 && principal().rights==WAY_RIGHT_CONSENT_PRESENT);
  }
  int fd=open("/dev/way-consent",O_RDWR);CHECK(fd>=0);
  if(requester) {
   struct reply r=call(fd,(struct command){.op='i',.ttl=120000});CHECK(!r.error && r.ticket);
   unsigned ids[2]={r.ticket,0};r=call(fd,(struct command){.op='w',.ticket=r.ticket});CHECK(!r.error);
   r=call(fd,(struct command){.op='i',.ttl=ttl});CHECK(!r.error && r.ticket);ids[1]=r.ticket;put(s[1],ids,sizeof(ids));
  }
  for(;;) {
   struct command c;get(s[1],&c,sizeof(c));if(c.op=='q')break;
   struct reply r=call(fd,c);put(s[1],&r,sizeof(r));
  }
  CHECK(!close(fd));_exit(0);
 }
 CHECK(!close(s[1]));if(requester) {unsigned ids[2];get(s[0],ids,sizeof(ids));p.retained=ids[0];p.live=ids[1];}
 return p;
}
static struct reply ask(struct party *p,unsigned op,unsigned ticket) {
 struct command c={.op=op,.ticket=ticket};put(p->sock,&c,sizeof(c));struct reply r;get(p->sock,&r,sizeof(r));return r;
}
static void finish(struct party *p) {
 struct command c={.op='q'};put(p->sock,&c,sizeof(c));join(p->pid);CHECK(!close(p->sock));
}
static struct way_consent_info info(unsigned ticket) {
 struct way_consent_info i={.ticket=ticket};CHECK(!ioctl(rootfd,WAY_CONSENT_IOC_READ,&i));return i;
}
static bool zero_token(struct reply r) {
 unsigned char z[16]={0};return !r.error && !memcmp(r.token,z,16);
}
static void full(void) {
 struct reply control=call(rootfd,(struct command){.op='i',.ttl=120000});CHECK(!control.error && control.ticket);
 CHECK(!call(rootfd,(struct command){.op='w',.ticket=control.ticket}).error);CHECK(!close(rootfd));
 rootfd=open("/dev/way-consent",O_RDWR);CHECK(rootfd>=0);
 struct party requesters[4],presenters[4];struct way_consent_info before[4];uint64_t lo[4],hi[4];
 for(unsigned i=0;i<4;i++) {
  requesters[i]=start(47100+i,true,120000);presenters[i]=start(47100+i,false,0);
  lo[i]=ns();before[i]=info(requesters[i].live);hi[i]=ns();
  lo[i]+=((uint64_t)before[i].remaining_ms-1)*1000000;hi[i]+=(uint64_t)before[i].remaining_ms*1000000;
  CHECK(before[i].state==WAY_CONSENT_ISSUED);
  CHECK(info(requesters[i].retained).state==WAY_CONSENT_WITHDRAWN);
 }
 struct way_consent_list list;CHECK(!ioctl(rootfd,WAY_CONSENT_IOC_LIST,&list) && list.count==4);
 struct reply ninth=call(rootfd,(struct command){.op='i',.ttl=120000});CHECK(ninth.error==ENOSPC);
 puts("WAY-RT4-CONTROL consent eight READable retained tickets, four LISTed waiting, root ISSUE ENOSPC at waiting limit (checked before table cap)");
 uint64_t start=ns();struct reply turn=ask(&presenters[0],'s',requesters[0].live);CHECK(!turn.error);
 for(unsigned i=1;i<4;i++)CHECK(ask(&presenters[i],'s',requesters[i].live).error==EBUSY);
 bool order=true,late=true,immutable=true,timing=true;unsigned current=0;uint64_t previous=start,turn_ms[3]={0};
 for(unsigned next=1;next<4;next++) {
  uint64_t limit=ns()+18000000000ULL;bool moved=false;struct reply won={0};int winner=-1;
  while(ns()<limit && !moved) {
   /* Ask the last queued presenter FIRST: an absent line would hand it the slot. */
   for(int i=3;i>=(int)next;i--) {
    struct reply r=ask(&presenters[i],'s',requesters[i].live);
    if(!r.error) {order=order && i==(int)next;moved=true;won=r;winner=i;break;}
    CHECK(r.error==EBUSY);
   }
   if(!moved)delay_ms(100);
  }
  CHECK(moved);uint64_t at=ns();turn_ms[next-1]=(at-previous)/1000000;
  timing=timing && won.end-turn.begin>=15000000000ULL && won.begin-turn.end<=18000000000ULL;turn=won;
  printf("WAY-RT4-DATA full-turn from=%u expected=%u actual=%d elapsed_ms=%"PRIu64" turn_ms=%"PRIu64" reverse_poll=1\n",current,next,winner,(at-start)/1000000,(at-previous)/1000000);previous=at;
  struct reply answer=ask(&presenters[current],'a',requesters[current].live);
  struct reply polled=ask(&requesters[current],'p',requesters[current].live);
  late=late && order && answer.error==ESTALE && polled.state==WAY_CONSENT_ISSUED && zero_token(polled);
  uint64_t read_start=ns();struct way_consent_info after=info(requesters[current].live);uint64_t read_end=ns();
  uint64_t after_lo=read_start+((uint64_t)after.remaining_ms-1)*1000000,after_hi=read_end+(uint64_t)after.remaining_ms*1000000;
  immutable=immutable && after_lo<=hi[current] && lo[current]<=after_hi;
  immutable=immutable && !memcmp(&after.request,&before[current].request,sizeof(after.request)) && !memcmp(after.hash,before[current].hash,sizeof(after.hash)) && !memcmp(&after.requester,&before[current].requester,sizeof(after.requester)) && after.remaining_ms<before[current].remaining_ms;
  /* All eight tickets must still exist at each handoff. */
  for(unsigned i=0;i<4;i++){(void)info(requesters[i].retained);(void)info(requesters[i].live);}
  current=next;
 }
 /* Free a waiting place, keeping all eight records: this isolates the table cap. */
 CHECK(!ask(&requesters[0],'w',requesters[0].live).error);
 ninth=call(rootfd,(struct command){.op='i',.ttl=120000});bool cap=ninth.error==ENOSPC;
 char detail[256];
 CHECK(snprintf(detail,sizeof(detail),"S2 full table stayed readable through three reverse-polled ordered presenter handoffs; observed turn_ms=%"PRIu64",%"PRIu64",%"PRIu64"; ninth refused with only three waiting",turn_ms[0],turn_ms[1],turn_ms[2])<(int)sizeof(detail));
 verdict("consent-full-turns",order && timing && immutable && cap,detail);
 verdict("consent-displaced-answer",late,"S2 three displaced cards reject late ANSWER ESTALE and return no token");
 for(unsigned i=0;i<4;i++){finish(&presenters[i]);finish(&requesters[i]);}
 struct reply recovered=call(rootfd,(struct command){.op='i',.ttl=5000});CHECK(!recovered.error && recovered.ticket);
 CHECK(!call(rootfd,(struct command){.op='w',.ticket=recovered.ticket}).error);
 puts("WAY-RT4-CONTROL consent requester closes freed table; root ISSUE and WITHDRAW recovered");
}
static void edges(void) {
 struct party a=start(47200,true,5000),b=start(47201,true,120000),c=start(47202,true,120000);
 struct party pa=start(47200,false,0),pb=start(47201,false,0),pc=start(47202,false,0);
 CHECK(!ask(&pa,'s',a.live).error);CHECK(ask(&pb,'s',b.live).error==EBUSY);
 /* B leaves its place unattended; C keeps its place beyond the 2 s lease. */
 CHECK(ask(&pc,'s',c.live).error==EBUSY);
 for(unsigned i=0;i<6;i++){delay_ms(400);CHECK(ask(&pc,'s',c.live).error==EBUSY);}
 struct reply p=ask(&a,'p',a.live);CHECK(p.state==WAY_CONSENT_SHOWN && zero_token(p));
 CHECK(!ask(&a,'w',a.live).error); /* Before the five-second deadline. */
 struct reply rb=ask(&pb,'s',b.live),rc=ask(&pc,'s',c.live);
 verdict("consent-line-withdraw",rb.error==EBUSY && !rc.error && ask(&pa,'a',a.live).error==ESTALE,"S2 expired queue place rejoins behind live waiter; withdrawing Shown frees slot and rejects late answer");
 finish(&pa);finish(&a);
 /* Withdraw another queued ticket close to, but strictly before, its deadline. */
 struct party d=start(47203,true,5000),pd=start(47203,false,0);
 CHECK(ask(&pd,'s',d.live).error==EBUSY);
 struct way_consent_info edge=info(d.live);CHECK(edge.remaining_ms>150);
 delay_ms(edge.remaining_ms-100);edge=info(d.live);
 CHECK(edge.state==WAY_CONSENT_ISSUED && edge.remaining_ms>0 && edge.remaining_ms<=150);
 CHECK(!ask(&d,'w',d.live).error);
 struct reply dw=ask(&d,'p',d.live);
 CHECK(dw.state==WAY_CONSENT_WITHDRAWN && zero_token(dw));
 CHECK(ask(&pd,'a',d.live).error==ESTALE);
 printf("WAY-RT4-CONTROL withdrawal remaining_ms=%u state=Withdrawn late_answer=ESTALE\n",edge.remaining_ms);
 finish(&pd);finish(&d);
 /* B's third issuance is short lived and deliberately left queued at expiry. */
 CHECK(!ask(&b,'w',b.live).error);
 struct command cmd={.op='i',.ttl=5000};put(b.sock,&cmd,sizeof(cmd));struct reply shortlife;get(b.sock,&shortlife,sizeof(shortlife));CHECK(!shortlife.error && shortlife.ticket);
 CHECK(ask(&pb,'s',shortlife.ticket).error==EBUSY);
 struct way_consent_info before=info(shortlife.ticket);CHECK(before.remaining_ms>0 && before.state==WAY_CONSENT_ISSUED);
 delay_ms(before.remaining_ms+30);
 struct reply after=ask(&b,'p',shortlife.ticket),show=ask(&pb,'s',shortlife.ticket),withdraw=ask(&b,'w',shortlife.ticket);
 printf("WAY-RT4-DATA expiry state=%u show=%d withdraw=%d\n",after.state,show.error,withdraw.error);
 verdict("consent-expiry-edge",after.state==WAY_CONSENT_EXPIRED && zero_token(after) && show.error==ESTALE && withdraw.error==EALREADY,"S2 queued ticket live before deadline, expired after it; no late transition/token");
 finish(&pb);finish(&pc);finish(&b);finish(&c);
}

static void deadlines(void) {
 struct party a=start(47500,true,5000),b=start(47501,true,120000),c=start(47502,true,120000);
 struct party pa=start(47500,false,0),pb=start(47501,false,0),pc=start(47502,false,0);
 CHECK(!ask(&pa,'s',a.live).error);CHECK(ask(&pb,'s',b.live).error==EBUSY);
 CHECK(ask(&pc,'s',c.live).error==EBUSY);
 uint64_t before=ns();struct way_consent_info shown=info(a.live);uint64_t after=ns();
 CHECK(shown.state==WAY_CONSENT_SHOWN && shown.remaining_ms>4000);
 uint64_t deadline_lo=before+(shown.remaining_ms-1)*1000000ULL,deadline_hi=after+shown.remaining_ms*1000000ULL;
 bool ordered=true;uint64_t handoff=0;
 while(ns()<deadline_hi+2000000000ULL) {
  struct reply last=ask(&pc,'s',c.live),next=ask(&pb,'s',b.live);
  ordered=ordered && last.error==EBUSY;
  if(!next.error){handoff=next.end;break;}
  CHECK(next.error==EBUSY);delay_ms(100);
 }
 CHECK(handoff);
 struct reply expired=ask(&a,'p',a.live),late=ask(&pa,'a',a.live);
 printf("WAY-RT4-DATA shown-deadline lo=%"PRIu64" hi=%"PRIu64" handoff=%"PRIu64" state=%u late_answer=%d\n",deadline_lo,deadline_hi,handoff,expired.state,late.error);
 verdict("consent-shown-deadline",ordered && handoff>=deadline_lo && handoff<=deadline_hi+1000000000ULL && expired.state==WAY_CONSENT_EXPIRED && zero_token(expired) && late.error==ESTALE,"S2 Shown five-second card expired with two refreshed waiters; later waiter polled first, oldest got slot; late ANSWER stale");
 struct reply answered=ask(&pb,'a',b.live),approved=ask(&b,'p',b.live);
 unsigned char zero[16]={0};
 verdict("consent-positive-answer",!answered.error && !approved.error && approved.state==WAY_CONSENT_APPROVED && memcmp(approved.token,zero,16),"S2 same-uid presenter SHOW then ANSWER succeeds and requester receives nonzero approval token");
 finish(&pa);finish(&pb);finish(&pc);finish(&a);finish(&b);finish(&c);
 /* Fixed offsets straddle the READ-derived deadline interval. The requester
  * and root READ race on the same absolute timer, rather than serial RPCs. */
 /* A race whose calls did not land inside the 10 ms window has asked nothing: the five
  * races are made again, by the same five users (each issues one ticket a try, inside
  * the three a minute it is given), up to three tries; the last prints NOTRUN. A try that
  * saw an inconsistent outcome is the verdict, whatever its timing (retry.h). */
 const int offsets[]={-2,0,2,-1,1};unsigned withdrawn=0,expired_count=0;bool consistent=true,near=true;
 enum rt4_next next=RT4_JUDGE;
 for(unsigned attempt=1;attempt<=RT4_TRIES;attempt++) {
 if(attempt>1){printf("WAY-RT4-DATA retry consent-withdraw-expiry-race scheduling missed the 10ms deadline window in try %u, every outcome consistent: again\n",attempt-1);withdrawn=expired_count=0;consistent=near=true;}
 for(unsigned i=0;i<sizeof(offsets)/sizeof(offsets[0]);i++) {
  struct party r=start(47510+i,true,5000),p=start(47510+i,false,0);
  CHECK(!ask(&p,'s',r.live).error);
  before=ns();shown=info(r.live);after=ns();CHECK(shown.state==WAY_CONSENT_SHOWN);
  deadline_lo=before+(shown.remaining_ms-1)*1000000ULL;deadline_hi=after+shown.remaining_ms*1000000ULL;
  uint64_t at=(deadline_lo+deadline_hi)/2+(int64_t)offsets[i]*1000000;
  struct command command={.op='w',.ticket=r.live,.at=at};put(r.sock,&command,sizeof(command));
  struct reply poll=call(rootfd,(struct command){.op='r',.ticket=r.live,.at=at}),w;get(r.sock,&w,sizeof(w));
  struct reply final=ask(&r,'p',r.live),answer=ask(&p,'a',r.live);
  bool w_ok=!w.error && final.state==WAY_CONSENT_WITHDRAWN && w.begin<deadline_hi;
  bool e_ok=w.error==EALREADY && final.state==WAY_CONSENT_EXPIRED && w.end>deadline_lo;
  withdrawn+=w_ok;expired_count+=e_ok;
  consistent=consistent && (w_ok || e_ok) && zero_token(final) && answer.error==ESTALE && !poll.error;
  near=near && w.begin+10000000>=deadline_lo && w.end<=deadline_hi+10000000 && poll.end<=deadline_hi+10000000;
  printf("WAY-RT4-DATA withdraw-race offset_ms=%d deadline=%"PRIu64",%"PRIu64" withdraw=%"PRIu64",%"PRIu64" errno=%d poll=%u final=%u\n",offsets[i],deadline_lo,deadline_hi,w.begin,w.end,w.error,poll.state,final.state);
  finish(&p);finish(&r);
 }
 next=rt4_next(near,!consistent,attempt);
 if(next!=RT4_AGAIN)break;
 }
 if(next==RT4_NOTRUN)puts("WAY-RT4-NOTRUN consent-withdraw-expiry-race scheduling missed the 10ms deadline window in each of three tries; consistency data retained");
 else if(!near)verdict("consent-withdraw-expiry-race",false,"S2 an outcome was inconsistent in a try whose calls missed the 10ms window: that is the verdict, not a retry (see the withdraw-race data)");
 else verdict("consent-withdraw-expiry-race",consistent && withdrawn && expired_count,"S2 five fixed-offset deadline races; each success began before deadline_hi and each EALREADY ended after deadline_lo; both outcomes, no token or late answer");
 printf("WAY-RT4-DATA withdraw-race totals withdrawn=%u expired=%u\n",withdrawn,expired_count);
}

int main(int argc,char **argv) {
 guest_only();CHECK(argc==2);rootfd=open("/dev/way-consent",O_RDWR);CHECK(rootfd>=0);
 if(!strcmp(argv[1],"full"))full();else if(!strcmp(argv[1],"edges"))edges();else {CHECK(!strcmp(argv[1],"deadlines"));deadlines();}
 printf("WAY-RT4-DONE consent-%s\n",argv[1]);return 0;
}
