/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "common.h"
#define AGENTS 320
#define UID 47300
struct agent {pid_t pid;int sock;uint64_t id;};
struct counts {unsigned admitted,refused;};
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
   struct counts c={0};
   for(unsigned i=0;i<calls;i++) {
    struct way_audit_emit e={.len=8};memcpy(e.payload,"RT4DEBT!",8);
    if(!ioctl(way,WAY_IOC_AUDIT_EMIT,&e)){CHECK(e.seq);c.admitted++;}
    else {CHECK(errno==EAGAIN);c.refused++;}
   }
   put(s[1],&c,sizeof(c));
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
 if(!shared_count)puts("WAY-RT4-NOTRUN audit-shared-debt observed zero shared GAPs after four 320-agent debt rounds");
 else verdict("audit-shared-debt",exact && spacing && anonymous,"S3 one uid caused anonymous shared debt; exact call/GAP accounting and >=1s shared spacing held (finite rounds, not universal 43/s proof)");
 printf("WAY-RT4-DATA shared-total records=%u drops=%"PRIu64"\n",shared_count,shared_drops);
 for(unsigned i=0;i<AGENTS;i++){unsigned stop=0;put(agents[i].sock,&stop,sizeof(stop));join(agents[i].pid);CHECK(!close(agents[i].sock));}
 puts("WAY-RT4-DONE audit");return 0;
}
