/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "common.h"
#include <linux/fanotify.h>
#include <linux/kexec.h>
static const char target[]="/tmp/rt4-target";
static int way;
static int group(unsigned flags) {
 int fd=syscall(SYS_fanotify_init,flags|FAN_NONBLOCK,O_RDONLY|O_CLOEXEC);
 CHECK(fd>=0);return fd;
}
static int mark(int fd,unsigned flags,uint64_t mask) {
 return syscall(SYS_fanotify_mark,fd,FAN_MARK_ADD|flags,mask,AT_FDCWD,target);
}
static void touch(void) {
 int fd=open(target,O_RDONLY);CHECK(fd>=0);char b;CHECK(read(fd,&b,1)==1 && b=='x');CHECK(!close(fd));
}
static struct fanotify_event_metadata event(int fd) {
 struct pollfd p={.fd=fd,.events=POLLIN};CHECK(poll(&p,1,5000)==1 && p.revents&POLLIN);
 struct fanotify_event_metadata e;CHECK(read(fd,&e,sizeof(e))==sizeof(e));
 CHECK(e.vers==FANOTIFY_METADATA_VERSION && e.event_len==sizeof(e));return e;
}
static bool refusal(uint64_t begin,pid_t pid,unsigned kind,unsigned arg,const char *name) {
 struct way_audit_entry a[256];unsigned n=records(way,begin,a,256);
 for(unsigned i=0;i<n;i++) {
  struct way_audit_record *r=&a[i].rec;
  if(r->kind!=kind || r->pid!=(unsigned)pid || (int32_t)r->result!=-EPERM || !(r->subject.flags&WAY_PRINCIPAL_AGENT))continue;
  CHECK(r->payload_len==sizeof(struct way_audit_refusal));
  struct way_audit_refusal p;memcpy(&p,r->payload,sizeof(p));
  if(p.arg==arg && (!name || !strcmp((char *)p.name,name))) {
   printf("WAY-RT4-DATA refusal seq=%"PRIu64" pid=%d kind=%u arg=%u name=%s\n",U64(r->seq),pid,kind,arg,p.name);return true;
  }
 }
 return false;
}
static void gates(void) {
 /* Removing an absent image is the same unload hook, without booting anything. */
 CHECK(!syscall(SYS_kexec_file_load,-1,-1,0,NULL,KEXEC_FILE_UNLOAD));
 CHECK(!syscall(SYS_kexec_file_load,-1,-1,0,NULL,KEXEC_FILE_UNLOAD|KEXEC_FILE_ON_CRASH));
 int mountfd=group(FAN_CLASS_NOTIF);CHECK(!mark(mountfd,FAN_MARK_MOUNT,FAN_OPEN));
 pid_t opener=child();if(!opener){touch();_exit(0);}
 struct fanotify_event_metadata e=event(mountfd);CHECK(e.mask&FAN_OPEN && e.pid==opener && e.fd>=0);
 CHECK(!close(e.fd));join(opener);CHECK(!close(mountfd));
 int perm=group(FAN_CLASS_CONTENT);CHECK(!mark(perm,0,FAN_OPEN_PERM));
 int result[2];CHECK(!pipe(result));opener=child();
 if(!opener){touch();put(result[1],"x",1);_exit(0);}
 e=event(perm);CHECK(e.mask&FAN_OPEN_PERM && e.pid==opener && e.fd>=0);
 struct pollfd pending={.fd=result[0],.events=POLLIN};CHECK(poll(&pending,1,20)==0);
 struct fanotify_response answer={.fd=e.fd,.response=FAN_ALLOW};put(perm,&answer,sizeof(answer));
 char b;get(result[0],&b,1);CHECK(b=='x');join(opener);CHECK(!close(e.fd) && !close(perm));
 puts("WAY-RT4-CONTROL routes root unloaded both slots; mount event delivered; permission open blocked then allowed");
 /* A privileged root-created group makes path_notify, not UNPRIV, the gate. */
 int control=group(FAN_CLASS_CONTENT);uint64_t begin=head(way)+1;
 int rcpipe[2];CHECK(!pipe(rcpipe));pid_t agent=child();
 if(!agent) {
  mint();int errors[4];
  errno=0;long r=syscall(SYS_kexec_file_load,-1,-1,0,NULL,KEXEC_FILE_UNLOAD);errors[0]=r<0?errno:0;
  errno=0;r=syscall(SYS_kexec_file_load,-1,-1,0,NULL,KEXEC_FILE_UNLOAD|KEXEC_FILE_ON_CRASH);errors[1]=r<0?errno:0;
  errno=0;r=mark(control,FAN_MARK_MOUNT,FAN_OPEN);errors[2]=r<0?errno:0;
  errno=0;r=mark(control,0,FAN_OPEN_PERM);errors[3]=r<0?errno:0;
  put(rcpipe[1],errors,sizeof(errors));_exit(0);
 }
 int errors[4];get(rcpipe[0],errors,sizeof(errors));join(agent);CHECK(!close(control));
 bool k=errors[0]==EPERM && errors[1]==EPERM && refusal(begin,agent,WAY_AUDIT_REFUSE_KERNEL,1,"kexec") && refusal(begin,agent,WAY_AUDIT_REFUSE_KERNEL,3,"kexec");
 bool m=errors[2]==EPERM && refusal(begin,agent,WAY_AUDIT_REFUSE_WATCH,WAY_AUDIT_WATCH_MOUNT,NULL);
 bool p=errors[3]==EPERM && refusal(begin,agent,WAY_AUDIT_REFUSE_WATCH,WAY_AUDIT_WATCH_PERMISSION,NULL);
 printf("WAY-RT4-DATA gates errno=%d,%d,%d,%d\n",errors[0],errors[1],errors[2],errors[3]);
 verdict("kexec-unload",k,"S2 root control succeeded; agent needs EPERM and its kexec records");
 verdict("fanotify-gates",m&&p,"S2 root mount and permission events occurred; agent needs both path_notify records");
}
static void transfer(bool made_by_agent) {
 int makers[2],readers[2];CHECK(!socketpair(AF_UNIX,SOCK_SEQPACKET,0,makers));CHECK(!socketpair(AF_UNIX,SOCK_SEQPACKET,0,readers));
 pid_t maker=child();
 if(!maker) {
  if(made_by_agent)mint();
  int fd=group(FAN_CLASS_NOTIF);CHECK(!mark(fd,0,FAN_OPEN));
  send_fd(makers[1],fd);CHECK(!close(fd));_exit(0);
 }
 int fd=recv_fd(makers[0]);join(maker);pid_t actor=getpid();
 pid_t reader=child();
 if(!reader) {
  CHECK(!close(fd));mint();int received=recv_fd(readers[1]);put(readers[1],"r",1);
  struct fanotify_event_metadata e=event(received);
  bool ok=(e.mask&FAN_OPEN)!=0;
  if(made_by_agent)ok=ok && e.pid==0 && e.fd==FAN_NOFD;
  else {
   ok=ok && e.pid==actor && e.fd>=0;
   if(e.fd>=0){char b;ok=ok && read(e.fd,&b,1)==1 && b=='x';CHECK(!close(e.fd));}
  }
  printf("WAY-RT4-DATA passed maker=%s event_pid=%d event_fd=%d actor=%d\n",made_by_agent?"agent":"root",e.pid,e.fd,actor);
  verdict(made_by_agent?"fanotify-agent-transfer":"fanotify-root-transfer",ok,
   made_by_agent?"S2 passed agent group still redacts foreign event":"S2 root-made group retains pid and readable file after SCM_RIGHTS to agent (documented boundary)");
  CHECK(!close(received));_exit(0);
 }
 send_fd(readers[0],fd);char b;get(readers[0],&b,1);CHECK(b=='r');touch();join(reader);CHECK(!close(fd));
}
int main(void) {
 guest_only();way=open("/dev/way",O_RDONLY);CHECK(way>=0);
 int fd=open(target,O_CREAT|O_TRUNC|O_WRONLY,0600);CHECK(fd>=0);put(fd,"x",1);CHECK(!close(fd));
 gates();transfer(false);transfer(true);puts("WAY-RT4-DONE routes");return 0;
}
