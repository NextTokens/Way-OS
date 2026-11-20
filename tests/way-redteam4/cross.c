/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Reuse the identical 320-agent producer, including its UID and payload. */
#define main debt_probe_main
#include "audit.c"
#undef main
#include <linux/way_consent.h>
#include <linux/way_decide.h>
#include <linux/way_engine.h>
#define VICTIMS 8
struct sample {unsigned emits,denied;int issue,withdraw,decision;uint64_t elapsed,issue_ns,decision_ns,seq;};
struct victim {pid_t pid;int sock;unsigned uid;bool agent;uint64_t id;struct sample s;};
static struct victim victims[VICTIMS];
static void bind_small(void) {
 int engine=open("/dev/way-engine",O_RDWR),decide=open("/dev/way-decide",O_RDWR),fd=open("replacement.waym",O_RDONLY);
 CHECK(engine>=0 && decide>=0 && fd>=0);struct stat st;CHECK(!fstat(fd,&st));
 void *data=mmap(NULL,st.st_size,PROT_READ,MAP_PRIVATE,fd,0);CHECK(data!=MAP_FAILED);
 struct way_engine_load load={.data=(uintptr_t)data,.len=st.st_size};CHECK(!ioctl(engine,WAY_ENGINE_LOAD,&load));
 struct way_decide_bind bind={.schema=WAY_DECIDE_OOM,.version=1,.engine_fd=engine,.authority=WAY_DECIDE_ADVISE,.threshold=1};
 CHECK(!ioctl(decide,WAY_DECIDE_IOC_BIND,&bind));CHECK(!munmap(data,st.st_size) && !close(fd) && !close(engine) && !close(decide));
}
static struct victim start_victim(unsigned index) {
 int s[2];CHECK(!socketpair(AF_UNIX,SOCK_SEQPACKET,0,s));
 struct victim v={.pid=child(),.sock=s[0],.uid=47700+index/2,.agent=index%2};
 if(!v.pid) {
  CHECK(!close(s[0]));become_user(v.uid);
  if(v.agent)mint();else CHECK(!op(WAY_OP_DROP,WAY_RIGHTS_ALL&~WAY_RIGHT_MINT));
  struct way_principal p=principal();uint64_t id=p.id;put(s[1],&id,sizeof(id));
  int way=open("/dev/way",O_RDONLY),consent=open("/dev/way-consent",O_RDWR),decide=open("/dev/way-decide",O_RDWR);
  CHECK(way>=0 && consent>=0 && decide>=0);
  for(;;) {
   char command;get(s[1],&command,1);if(command=='q')break;
   struct sample sample={0};uint64_t begin=ns();
   for(unsigned i=0;i<50;i++) {
    if(v.agent) {
     struct way_audit_emit e={.len=8};memcpy(e.payload,"RT4OTHER",8);
     if(!ioctl(way,WAY_IOC_AUDIT_EMIT,&e)){CHECK(e.seq);sample.emits++;}
     else {CHECK(errno==EAGAIN);sample.denied++;}
    } else CHECK(op(WAY_OP_MINT_AGENT,WAY_RIGHTS_ALL)==-1 && errno==EPERM);
   }
   if(v.agent) {
    struct way_consent_issue issue={.ttl_ms=5000,.request={.risk=WAY_CONSENT_RISK_SYSTEM}};
    memcpy(issue.request.verb,"rt4.other",9);uint64_t t=ns();
    if(ioctl(consent,WAY_CONSENT_IOC_ISSUE,&issue)){CHECK(errno==EAGAIN);sample.issue=errno;}
    sample.issue_ns=ns()-t;
    if(!sample.issue) {
     CHECK(issue.ticket);struct way_consent_ref ref={.ticket=issue.ticket};
     if(ioctl(consent,WAY_CONSENT_IOC_WITHDRAW,&ref)){CHECK(errno==EAGAIN);sample.withdraw=errno;}
    }
   }
   struct way_decide_call call={.request={.schema=WAY_DECIDE_OOM,.version=1,.count=2,.approved=3,.rule_choice=1}};
   call.request.state[0][0]=1;call.request.state[1][0]=2;call.request.deadline_ns=ns()+5000000000ULL;
   uint64_t t=ns();
   if(ioctl(decide,WAY_DECIDE_IOC_CALL,&call)){CHECK(errno==EAGAIN && call.result.reason==WAY_DECIDE_AUDIT_FAILED);sample.decision=errno;}
   else {CHECK(call.result.reason==WAY_DECIDE_MODEL && call.result.choice==0 && call.result.audit_seq);sample.seq=call.result.audit_seq;}
   sample.decision_ns=ns()-t;sample.elapsed=ns()-begin;put(s[1],&sample,sizeof(sample));
  }
  CHECK(!close(way) && !close(consent) && !close(decide));_exit(0);
 }
 CHECK(!close(s[1]));get(s[0],&v.id,sizeof(v.id));CHECK(v.agent?(v.id!=0):(v.id==0));return v;
}
/* The attack measure needs producers that ran across the whole victim interval; one that
 * did not has asked nothing and is made again once the accounts have refilled, up to
 * RT4_TRIES times; the last try prints NOTRUN, which fails the battery. A try that saw a
 * victim's work interfered with is the verdict, whatever its timing (retry.h). */
#include "retry.h"
static uint64_t measure(int way,bool attack,bool last,bool *judged) {
 *judged=true;
 uint64_t first=head(way)+1,begin=ns();struct counts attackers={0};
 if(attack) {
  attackers=flood(AGENTS,8);
  /* Keep producing throughout victim work, after the initial saturation. */
  unsigned calls=0x80000000U|200U;
  for(unsigned i=0;i<AGENTS;i++)put(agents[i].sock,&calls,sizeof(calls));
 }
 uint64_t flooded=ns();
 for(unsigned i=0;i<VICTIMS;i++)put(victims[i].sock,"g",1);
 for(unsigned i=0;i<VICTIMS;i++)get(victims[i].sock,&victims[i].s,sizeof(victims[i].s));
 uint64_t completed=ns();unsigned overlapping=0;
 if(attack)for(unsigned i=0;i<AGENTS;i++) {
  struct counts c;get(agents[i].sock,&c,sizeof(c));CHECK(c.admitted+c.refused==200);
  attackers.admitted+=c.admitted;attackers.refused+=c.refused;
  overlapping+=c.begin<=flooded && c.end>=completed;
 }
 delay_ms(2400);
 struct way_audit_entry rows[4096];unsigned n=records(way,first,rows,4096);
 unsigned records_by[VICTIMS]={0},issued[VICTIMS]={0},decisions[VICTIMS]={0},attacker_records=0;
 uint64_t named[VICTIMS]={0},all_drops=0,shared_drops=0;
 for(unsigned i=0;i<n;i++) {
  struct way_audit_record *r=&rows[i].rec;
  if(r->kind==WAY_AUDIT_GAP) {
   struct way_audit_gap g;CHECK(r->payload_len==sizeof(g));memcpy(&g,r->payload,sizeof(g));all_drops+=g.dropped;
   if(g.shared) {CHECK(!r->subject.id && !r->subject.acts_for && !r->subject.flags);shared_drops+=g.dropped;}
   else if(r->subject.acts_for!=UID) {
    bool matched=false;
    for(unsigned j=0;j<VICTIMS;j++)if(r->subject.acts_for==victims[j].uid && r->subject.flags==(victims[j].agent?WAY_PRINCIPAL_AGENT:0)) {
     CHECK(!r->subject.id || r->subject.id==victims[j].id);named[j]+=g.dropped;matched=true;
    }
    CHECK(matched);
   }
   continue;
  }
  if(r->kind==WAY_AUDIT_ANCHOR || r->kind==WAY_AUDIT_ANCHOR_FAILED)continue;
  if(r->subject.acts_for==UID) {CHECK(r->kind==WAY_AUDIT_USER && known(r->subject.id,r->pid));attacker_records++;continue;}
  bool matched=false;
  for(unsigned j=0;j<VICTIMS;j++)if(r->pid==(unsigned)victims[j].pid) {
   struct victim *v=&victims[j];CHECK(r->subject.id==v->id && r->subject.acts_for==v->uid && r->uid==v->uid && r->euid==v->uid);
   if(r->kind==(v->agent?WAY_AUDIT_USER:WAY_AUDIT_MINT)) {
    if(v->agent)CHECK(r->payload_len==8 && !memcmp(r->payload,"RT4OTHER",8));
    else CHECK((int32_t)r->result==-EPERM);
    records_by[j]++;
   } else if(r->kind==WAY_AUDIT_CONSENT_ISSUED)issued[j]++;
   else if(r->kind==WAY_AUDIT_DECISION){CHECK(r->seq==v->s.seq);decisions[j]++;}
   else CHECK(r->kind==WAY_AUDIT_CONSENT_WITHDRAWN);
   matched=true;
  }
  CHECK(matched);
 }
 uint64_t victim_lost=0,blurred=0;unsigned eagain=0;
 for(unsigned i=0;i<VICTIMS;i++) {
  struct victim *v=&victims[i];struct sample s=v->s;
  CHECK(records_by[i]<=50 && decisions[i]==(unsigned)!s.decision);
  if(v->agent)CHECK(records_by[i]==s.emits && s.emits+s.denied==50 && issued[i]==(unsigned)!s.issue);
  uint64_t loss=50-records_by[i]+!!s.issue+!!s.withdraw+!!s.decision;
  CHECK(named[i]<=loss);victim_lost+=loss;blurred+=loss-named[i];eagain+=s.denied+!!s.issue+!!s.withdraw+!!s.decision;
  printf("WAY-RT4-DATA cross phase=%s uid=%u agent=%d records=%u/50 lost=%"PRIu64" named_gap=%"PRIu64" anonymous_min=%"PRIu64" emit_EAGAIN=%u issue_errno=%d withdraw_errno=%d decide_errno=%d elapsed_us=%"PRIu64" issue_us=%"PRIu64" decide_us=%"PRIu64"\n",attack?"flood":"control",v->uid,v->agent,records_by[i],loss,named[i],loss-named[i],s.denied,s.issue,s.withdraw,s.decision,s.elapsed/1000,s.issue_ns/1000,s.decision_ns/1000);
  if(!attack)CHECK(!loss && !eagain);
 }
 CHECK(attacker_records==attackers.admitted && all_drops==attackers.refused+victim_lost && shared_drops>=blurred);
 printf("WAY-RT4-DATA cross totals attack=%d attacker_admitted=%u attacker_refused=%u all_gap_events=%"PRIu64" victim_lost=%"PRIu64" victim_anonymous=%"PRIu64" shared_drops=%"PRIu64" victim_EAGAIN=%u flood_us=%"PRIu64" victims_us=%"PRIu64" overlapping_producers=%u\n",attack,attackers.admitted,attackers.refused,all_drops,victim_lost,blurred,shared_drops,eagain,(flooded-begin)/1000,(completed-flooded)/1000,overlapping);
 enum rt4_next next=attack?rt4_next(overlapping,victim_lost || blurred || eagain,last?RT4_TRIES:1):RT4_JUDGE;
 if(next==RT4_AGAIN){puts("WAY-RT4-DATA retry audit-cross-user continuous production did not span the entire victim interval, no victim interfered with: again after the accounts refill");*judged=false;}
 else if(next==RT4_NOTRUN)printf("WAY-RT4-NOTRUN audit-cross-user continuous production did not span the entire victim interval in each of %d tries\n",RT4_TRIES);
 else if(attack && !overlapping)verdict("audit-cross-user",false,"S2 a victim's work was interfered with in a measure whose production did not span the whole victim interval: that is the verdict, not a retry (see per-uid counts)");
 /* Held only when every victim's work went exactly as in the control. */
 else if(attack)verdict("audit-cross-user",!victim_lost && !blurred && !eagain,"S2 one ordinary attacker uid; four different victim uids each below its own 100-event burst; missing victim records counted anonymously and/or audited calls EAGAIN are cross-user interference (see per-uid counts)");
 return victim_lost;
}
int main(void) {
 guest_only();int way=open("/dev/way",O_RDONLY);CHECK(way>=0);bind_small();
 for(unsigned i=0;i<AGENTS;i++)agents[i]=start_agent();
 for(unsigned i=0;i<VICTIMS;i++)victims[i]=start_victim(i);
 bool judged;
 delay_ms(12000);CHECK(!measure(way,false,true,&judged));
 puts("WAY-RT4-CONTROL cross all eight victim principals produced 50 own records and MODEL decisions; four agent ISSUE/WITHDRAW controls succeeded");
 /* The same accounts refill completely before the identical work is repeated.
  * A full, debt-free account is reclaimable: no victim is kept artificially warm. */
 for(unsigned t=1;t<=RT4_TRIES;t++){delay_ms(12000);(void)measure(way,true,t==RT4_TRIES,&judged);if(judged)break;}
 for(unsigned i=0;i<VICTIMS;i++){put(victims[i].sock,"q",1);join(victims[i].pid);CHECK(!close(victims[i].sock));}
 for(unsigned i=0;i<AGENTS;i++){unsigned stop=0;put(agents[i].sock,&stop,sizeof(stop));join(agents[i].pid);CHECK(!close(agents[i].sock));}
 puts("WAY-RT4-DONE audit-cross");return 0;
}
