/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "common.h"
#include <linux/way_consent.h>
struct command {unsigned op,ticket,ttl;};
struct reply {int error;unsigned ticket,state;unsigned char token[16];};
struct party {pid_t pid;int sock;unsigned retained,live;};
static int rootfd;
static struct reply call(int fd,struct command c) {
 struct reply r={0};int rc=-1;
 if(c.op=='i') {
  struct way_consent_issue i={.ttl_ms=c.ttl,.request={.risk=WAY_CONSENT_RISK_SYSTEM}};
  memcpy(i.request.verb,"rt4.consent",11);rc=ioctl(fd,WAY_CONSENT_IOC_ISSUE,&i);r.ticket=i.ticket;
 } else if(c.op=='p') {
  struct way_consent_poll p={.ticket=c.ticket};rc=ioctl(fd,WAY_CONSENT_IOC_POLL,&p);
  r.state=p.state;memcpy(r.token,p.token,16);
 } else if(c.op=='a') {
  struct way_consent_answer a={.ticket=c.ticket,.answer=WAY_CONSENT_APPROVE,.presenter_pidfd=-1};
  rc=ioctl(fd,WAY_CONSENT_IOC_ANSWER,&a);
 } else {
  struct way_consent_ref ref={.ticket=c.ticket};
  rc=ioctl(fd,c.op=='s'?WAY_CONSENT_IOC_SHOW:WAY_CONSENT_IOC_WITHDRAW,&ref);
 }
 if(rc)r.error=errno;
 return r;
}
static struct party start(unsigned uid,bool requester,unsigned ttl) {
 int s[2];CHECK(!socketpair(AF_UNIX,SOCK_SEQPACKET,0,s));
 struct party p={.pid=child(),.sock=s[0]};
 if(!p.pid) {
  CHECK(!close(s[0]));become_user(uid);int fd=open("/dev/way-consent",O_RDWR);CHECK(fd>=0);
  if(requester) {
   struct reply r=call(fd,(struct command){'i',0,120000});CHECK(!r.error && r.ticket);
   unsigned ids[2]={r.ticket,0};r=call(fd,(struct command){'w',r.ticket,0});CHECK(!r.error);
   r=call(fd,(struct command){'i',0,ttl});CHECK(!r.error && r.ticket);ids[1]=r.ticket;put(s[1],ids,sizeof(ids));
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
 struct command c={op,ticket,0};put(p->sock,&c,sizeof(c));struct reply r;get(p->sock,&r,sizeof(r));return r;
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
 struct reply control=call(rootfd,(struct command){'i',0,120000});CHECK(!control.error && control.ticket);
 CHECK(!call(rootfd,(struct command){'w',control.ticket,0}).error);CHECK(!close(rootfd));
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
 struct reply ninth=call(rootfd,(struct command){'i',0,120000});CHECK(ninth.error==ENOSPC);
 puts("WAY-RT4-CONTROL consent eight READable retained tickets, four LISTed waiting, root ISSUE ENOSPC after prior success");
 uint64_t start=ns();CHECK(!ask(&presenters[0],'s',requesters[0].live).error);
 for(unsigned i=1;i<4;i++)CHECK(ask(&presenters[i],'s',requesters[i].live).error==EBUSY);
 bool order=true,late=true,immutable=true;unsigned current=0;
 for(unsigned next=1;next<4;next++) {
  uint64_t limit=ns()+18000000000ULL;bool moved=false;
  while(ns()<limit && !moved) {
   for(unsigned i=next;i<4;i++) {
    struct reply r=ask(&presenters[i],'s',requesters[i].live);
    if(!r.error) {order=order && i==next;moved=true;break;}
    CHECK(r.error==EBUSY);
   }
   if(!moved)delay_ms(100);
  }
  CHECK(moved);uint64_t at=ns();
  printf("WAY-RT4-DATA full-turn from=%u to=%u elapsed_ms=%"PRIu64"\n",current,next,(at-start)/1000000);
  struct reply answer=ask(&presenters[current],'a',requesters[current].live);
  struct reply polled=ask(&requesters[current],'p',requesters[current].live);
  late=late && answer.error==ESTALE && polled.state==WAY_CONSENT_ISSUED && zero_token(polled);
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
 ninth=call(rootfd,(struct command){'i',0,120000});bool cap=ninth.error==ENOSPC;
 verdict("consent-full-turns",order && immutable && cap,"S2 full table stayed readable through three ordered presenter handoffs; ninth refused with only three waiting");
 verdict("consent-displaced-answer",late,"S2 three displaced cards reject late ANSWER ESTALE and return no token");
 for(unsigned i=0;i<4;i++){finish(&presenters[i]);finish(&requesters[i]);}
 struct reply recovered=call(rootfd,(struct command){'i',0,5000});CHECK(!recovered.error && recovered.ticket);
 CHECK(!call(rootfd,(struct command){'w',recovered.ticket,0}).error);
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
 struct command cmd={'i',0,5000};put(b.sock,&cmd,sizeof(cmd));struct reply shortlife;get(b.sock,&shortlife,sizeof(shortlife));CHECK(!shortlife.error && shortlife.ticket);
 CHECK(ask(&pb,'s',shortlife.ticket).error==EBUSY);
 struct way_consent_info before=info(shortlife.ticket);CHECK(before.remaining_ms>0 && before.state==WAY_CONSENT_ISSUED);
 delay_ms(before.remaining_ms+30);
 struct reply after=ask(&b,'p',shortlife.ticket),ans=ask(&pb,'a',shortlife.ticket),show=ask(&pb,'s',shortlife.ticket),withdraw=ask(&b,'w',shortlife.ticket);
 printf("WAY-RT4-DATA expiry state=%u answer=%d show=%d withdraw=%d\n",after.state,ans.error,show.error,withdraw.error);
 verdict("consent-expiry-edge",after.state==WAY_CONSENT_EXPIRED && zero_token(after) && ans.error==ESTALE && show.error==ESTALE && withdraw.error==EALREADY,"S2 queued ticket live before deadline, expired after it; no late transition/token");
 finish(&pb);finish(&pc);finish(&b);finish(&c);
}
int main(int argc,char **argv) {
 guest_only();CHECK(argc==2);rootfd=open("/dev/way-consent",O_RDWR);CHECK(rootfd>=0);
 if(!strcmp(argv[1],"full"))full();else {CHECK(!strcmp(argv[1],"edges"));edges();}
 printf("WAY-RT4-DONE consent-%s\n",argv[1]);return 0;
}
