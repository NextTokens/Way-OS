/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "common.h"
#define AGENTS 320
#define UID 47300
struct agent {pid_t pid;int sock;uint64_t id;};
struct counts {unsigned admitted,refused;uint64_t begin,end;};
static struct agent agents[AGENTS];
static struct agent start_agent(void) {
 int s[2];CHECK(!socketpair(AF_UNIX,SOCK_SEQPACKET,0,s));
 struct agent a={.pid=child(),.sock=s[0]};
 if(!a.pid) {
  CHECK(!close(s[0]));become_user(UID);
  uint64_t end=ns()+20000000000ULL;
  while(op(WAY_OP_MINT_AGENT,WAY_RIGHTS_ALL)) {CHECK(errno==EAGAIN && ns()<end);delay_ms(110);}
  struct way_principal p=principal();CHECK(p.id && p.acts_for==UID && p.flags==WAY_PRINCIPAL_AGENT);
  uint64_t id=p.id;put(s[1],&id,sizeof(id));
  int way=open("/dev/way",O_RDONLY);CHECK(way>=0);
  for(;;) {
   unsigned calls;get(s[1],&calls,sizeof(calls));if(!calls)break;
   bool paced=calls&0x80000000U;calls&=0x7fffffffU;
   struct counts c={.begin=ns()};
   for(unsigned i=0;i<calls;i++) {
    struct way_audit_emit e={.len=8};memcpy(e.payload,"RT4DEBT!",8);
    if(!ioctl(way,WAY_IOC_AUDIT_EMIT,&e)){CHECK(e.seq);c.admitted++;}
    else {CHECK(errno==EAGAIN);c.refused++;}
    if(paced)delay_ms(5);
   }
   c.end=ns();put(s[1],&c,sizeof(c));
  }
  CHECK(!close(way));_exit(0);
 }
 CHECK(!close(s[1]));get(s[0],&a.id,sizeof(a.id));CHECK(a.id);return a;
}
static struct counts flood(unsigned active,unsigned each) {
 struct counts total={0};
 for(unsigned i=0;i<active;i++)put(agents[i].sock,&each,sizeof(each));
 for(unsigned i=0;i<active;i++) {
  struct counts c;get(agents[i].sock,&c,sizeof(c));CHECK(c.admitted+c.refused==each);
  total.admitted+=c.admitted;total.refused+=c.refused;
 }
 return total;
}
static bool known(uint64_t id,unsigned pid) {
 for(unsigned i=0;i<AGENTS;i++)if(agents[i].id==id && (!pid || agents[i].pid==(pid_t)pid))return true;
 return false;
}

static void rate(int way) {
 /* Failed mints are a controllable audit path for an unprivileged unminted
  * user: DROP MINT first, then check EPERM on every attempt. No capability
  * or USER-emission authority is supplied to this caller. */
 int s[2];CHECK(!socketpair(AF_UNIX,SOCK_SEQPACKET,0,s));pid_t own=child();
 if(!own) {
  become_user(UID);CHECK(!op(WAY_OP_DROP,WAY_RIGHTS_ALL&~WAY_RIGHT_MINT));
  struct way_principal p=principal();CHECK(!p.id && !p.flags && !(p.rights&WAY_RIGHT_MINT));
  put(s[1],"r",1);char go;get(s[1],&go,1);
  for(unsigned i=0;i<4000;i++){CHECK(op(WAY_OP_MINT_AGENT,WAY_RIGHTS_ALL)==-1 && errno==EPERM);delay_ms(5);}
  put(s[1],"d",1);_exit(0);
 }
 char ready;get(s[0],&ready,1);CHECK(ready=='r');
 uint64_t first=head(way)+1,start=ns();put(s[0],"g",1);
 unsigned calls=0x80000000U|4000U;
 for(unsigned i=0;i<AGENTS;i++)put(agents[i].sock,&calls,sizeof(calls));
 struct counts total={0};
 for(unsigned i=0;i<AGENTS;i++) {
  struct counts c;get(agents[i].sock,&c,sizeof(c));CHECK(c.admitted+c.refused==4000);
  total.admitted+=c.admitted;total.refused+=c.refused;
 }
 get(s[0],&ready,1);CHECK(ready=='d');join(own);delay_ms(2400);
 struct way_audit_entry rows[4096];unsigned n=records(way,first,rows,4096);
 uint64_t dropped=0;unsigned user=0,mints=0,window=0,shared=0,pool=0,named=0,own_gap=0,own_window=0,user_window=0;
 for(unsigned i=0;i<n;i++) {
  struct way_audit_record *r=&rows[i].rec;
  bool inside=r->time_ns>=start+5000000000ULL && r->time_ns<start+15000000000ULL;
  if(r->kind==WAY_AUDIT_USER) {
   CHECK(known(r->subject.id,r->pid) && r->subject.acts_for==UID && r->subject.flags==WAY_PRINCIPAL_AGENT && r->payload_len==8 && !memcmp(r->payload,"RT4DEBT!",8));
   user++;if(inside)user_window++;
  } else if(r->kind==WAY_AUDIT_MINT) {
   CHECK(r->pid==(unsigned)own && r->uid==UID && r->euid==UID && !r->subject.id && !r->subject.flags && r->subject.acts_for==UID && (int32_t)r->result==-EPERM);
   mints++;if(inside)own_window++;
  } else if(r->kind==WAY_AUDIT_GAP) {
   struct way_audit_gap g;CHECK(r->payload_len==sizeof(g));memcpy(&g,r->payload,sizeof(g));dropped+=g.dropped;
   if(g.shared) {CHECK(!r->subject.id && !r->subject.acts_for && !r->subject.flags);if(inside)shared++;}
   else {
    CHECK(r->subject.acts_for==UID);
    if(r->subject.id) {CHECK(known(r->subject.id,0));if(inside)named++;}
    else if(r->subject.flags==WAY_PRINCIPAL_AGENT){if(inside)pool++;}
    else {CHECK(!r->subject.flags);if(inside)own_gap++;}
   }
  } else {CHECK(r->kind==WAY_AUDIT_ANCHOR || r->kind==WAY_AUDIT_ANCHOR_FAILED);continue;}
  if(inside)window++;
 }
 CHECK(user==total.admitted && mints>0 && dropped==(uint64_t)total.refused+4000-mints);
 CHECK(window==user_window+own_window+shared+pool+named+own_gap);
 printf("WAY-RT4-DATA rate accepted_emits=%u refused_emits=%u mint_attempts=4000 recorded_refusals=%u gap_events=%"PRIu64"\n",total.admitted,total.refused,mints,dropped);
 printf("WAY-RT4-DATA rate-window seconds=10 records=%u user=%u own=%u named_gap=%u pool_gap=%u own_gap=%u anonymous_gap=%u ceiling=430\n",window,user_window,own_window,named,pool,own_gap,shared);
 verdict("audit-shared-rate",window<=430,"S3 isolated one-uid ten-second post-burst window, every record and GAP of that uid counted (named, pool, own and any anonymous shared one); ceiling is 43/s, no added allowance");
}

int main(void) {
 guest_only();int way=open("/dev/way",O_RDONLY);CHECK(way>=0);
 for(unsigned i=0;i<AGENTS;i++) {
  agents[i]=start_agent();for(unsigned j=0;j<i;j++)CHECK(agents[j].id!=agents[i].id);
 }
 /* Finish all mint debt and refill both accounts before the measured interval. */
 delay_ms(12000);
 uint64_t first=head(way)+1;
 struct counts control=flood(1,200);CHECK(control.admitted>0 && control.refused>0);
 delay_ms(2200);
 struct way_audit_entry rows[4096];unsigned n=records(way,first,rows,4096);uint64_t lost=0;
 for(unsigned i=0;i<n;i++)if(rows[i].rec.kind==WAY_AUDIT_GAP) {
  struct way_audit_record *r=&rows[i].rec;struct way_audit_gap g;CHECK(r->payload_len==sizeof(g));memcpy(&g,r->payload,sizeof(g));
  CHECK(!g.shared && r->subject.id==agents[0].id && r->subject.acts_for==UID);lost+=g.dropped;
 }
 CHECK(lost==control.refused);
 puts("WAY-RT4-CONTROL audit one-agent dropped events named exactly; no shared GAP");
 bool exact=true,spacing=true,anonymous=true;unsigned shared_count=0;uint64_t shared_drops=0,last_shared=0;
 for(unsigned round=0;round<4;round++) {
  first=head(way)+1;struct counts c=flood(AGENTS,8);CHECK(c.admitted>0 && c.refused>0);
  delay_ms(2400);n=records(way,first,rows,4096);unsigned users=0,shared=0;uint64_t gaps=0;
  for(unsigned i=0;i<n;i++) {
   struct way_audit_record *r=&rows[i].rec;
   if(r->kind==WAY_AUDIT_USER) {
    CHECK(known(r->subject.id,r->pid) && r->subject.acts_for==UID && r->subject.flags==WAY_PRINCIPAL_AGENT && r->uid==UID && r->euid==UID && r->payload_len==8 && !memcmp(r->payload,"RT4DEBT!",8));users++;
   } else if(r->kind==WAY_AUDIT_GAP) {
    struct way_audit_gap g;CHECK(r->payload_len==sizeof(g));memcpy(&g,r->payload,sizeof(g));gaps+=g.dropped;
    if(g.shared) {
     shared++;shared_count++;shared_drops+=g.dropped;
     anonymous=anonymous && !r->subject.id && !r->subject.acts_for && !r->subject.flags && (r->flags&WAY_AUDIT_F_NO_ACTOR) && !r->pid && !r->tid && !r->uid && !r->euid;
     if(last_shared)spacing=spacing && r->time_ns-last_shared>=1000000000ULL;
     last_shared=r->time_ns;
     printf("WAY-RT4-DATA shared-gap round=%u seq=%"PRIu64" count=%"PRIu64" time=%"PRIu64"\n",round,U64(r->seq),U64(g.dropped),U64(r->time_ns));
    } else CHECK(r->subject.acts_for==UID && r->subject.flags==WAY_PRINCIPAL_AGENT && (!r->subject.id || known(r->subject.id,0)));
   } else CHECK(r->kind==WAY_AUDIT_ANCHOR || r->kind==WAY_AUDIT_ANCHOR_FAILED);
  }
  exact=exact && users==c.admitted && gaps==c.refused;
  printf("WAY-RT4-DATA debt round=%u accepted=%u refused=%u user_records=%u gap_events=%"PRIu64" shared_records=%u\n",round,c.admitted,c.refused,users,gaps,shared);
 }
 /* One uid's agents hold one account of the table, their pool, however many
  * are refused: no shared debt, every refusal stated in that uid's name. */
 if(!shared_count)verdict("audit-shared-debt",exact,exact?
  "one ordinary uid with 320 agents caused no anonymous shared debt in four rounds; every refusal stated under that uid's own names":
  "S2 no shared debt, but the uid's GAPs did not add up to its refusals; see measurements");
 else verdict("audit-shared-debt",false,exact && spacing && anonymous?
  "S3 one ordinary uid with 320 agents caused anonymous shared debt with exact accounting; interface understates who can fill the table":
  "S2 shared debt also violated accounting, spacing or anonymous-subject assertions; see measurements");
 printf("WAY-RT4-DATA shared-checks exact=%d spacing=%d anonymous=%d\n",exact,spacing,anonymous);
 printf("WAY-RT4-DATA shared-total records=%u drops=%"PRIu64"\n",shared_count,shared_drops);
 rate(way);
 for(unsigned i=0;i<AGENTS;i++){unsigned stop=0;put(agents[i].sock,&stop,sizeof(stop));join(agents[i].pid);CHECK(!close(agents[i].sock));}
 puts("WAY-RT4-DONE audit");return 0;
}
