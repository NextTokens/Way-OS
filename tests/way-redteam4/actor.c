/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "common.h"
#include <sys/mount.h>
static void readable(const char *p) {
 int fd=open(p,O_RDONLY);CHECK(fd>=0);char b[32];CHECK(read(fd,b,sizeof(b))>0);CHECK(!close(fd));
}
int main(void) {
 guest_only();int way=open("/dev/way",O_RDONLY);CHECK(way>=0);
 CHECK(!mkdir("/tmp/rt4-trace",0755));CHECK(!mkdir("/tmp/rt4-overlay",0755));
 CHECK(!mount("tracefs","/tmp/rt4-trace","tracefs",0,""));
 /* Make the exact lower file reachable by uid 47002 as a non-agent too. */
 CHECK(!chmod("/tmp/rt4-trace",0755));CHECK(!chmod("/tmp/rt4-trace/trace",0444));
 CHECK(!mkdir("/tmp/rt4-upper",0755) && !mkdir("/tmp/rt4-work",0755));
 CHECK(!mount("overlay","/tmp/rt4-overlay","overlay",0,"lowerdir=/tmp/rt4-trace,upperdir=/tmp/rt4-upper,workdir=/tmp/rt4-work"));
 readable("/tmp/rt4-overlay/trace");
 int c[2];CHECK(!pipe(c));uint64_t start=head(way)+1;pid_t agent=child();
 if(!agent) {
  become_user(47002);readable("/tmp/rt4-overlay/trace");
  puts("WAY-RT4-CONTROL actor same non-root caller read root-mounted overlay before mint");
  mint();struct way_principal p=principal();put(c[1],&p,sizeof(p));
  errno=0;int fd=open("/tmp/rt4-overlay/trace",O_RDONLY);int e=fd<0?errno:0;
  put(c[1],&e,sizeof(e));if(fd>=0)CHECK(!close(fd));_exit(0);
 }
 struct way_principal p;int error;get(c[0],&p,sizeof(p));get(c[0],&error,sizeof(error));join(agent);
 struct way_audit_entry rows[64];unsigned n=records(way,start,rows,64);bool seen=false,stamp=false;
 for(unsigned i=0;i<n;i++) {
  struct way_audit_record *r=&rows[i].rec;
  if(r->kind!=WAY_AUDIT_REFUSE_KERNEL || r->subject.id!=p.id)continue;
  CHECK(r->payload_len==sizeof(struct way_audit_refusal));
  struct way_audit_refusal f;memcpy(&f,r->payload,sizeof(f));
  if(strcmp((char *)f.name,"tracefs"))continue;
  seen=true;stamp=r->pid==(unsigned)agent && r->tid==(unsigned)agent && r->uid==47002 && r->euid==47002 && !(r->flags&WAY_AUDIT_F_NO_ACTOR) && r->subject.acts_for==47002 && r->subject.flags==WAY_PRINCIPAL_AGENT && (int32_t)r->result==-EPERM;
  printf("WAY-RT4-DATA actor seq=%"PRIu64" child=%d id=%"PRIu64" pid=%u tid=%u uid=%u euid=%u mounter_uid=0\n",U64(r->seq),agent,U64(p.id),r->pid,r->tid,r->uid,r->euid);
 }
 verdict("audit-borrowed-actor",error==EPERM && seen && stamp,"S2 overlay lower open refused and stamped with agent real uid/euid, not root mounter");
 CHECK(!umount("/tmp/rt4-overlay") && !umount("/tmp/rt4-trace"));
 puts("WAY-RT4-DONE actor");return 0;
}
