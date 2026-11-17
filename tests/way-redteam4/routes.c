/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "common.h"
#include <linux/fanotify.h>
#include <linux/kexec.h>
#include <linux/capability.h>
#ifndef WAY_AUDIT_WATCH_READ /* a kernel that does not judge who reads and answers */
#define WAY_AUDIT_WATCH_READ 5
#define WAY_AUDIT_WATCH_RESPONSE 6
#endif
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
/* What the reader that was sent a group met there; it reports, the parent judges. */
struct seen {int got,err,kind_ok,pid,fd,readable,answered,answer_err;};
static bool same_file(int fd) {
 struct stat actual,wanted;CHECK(!fstat(fd,&actual) && !stat(target,&wanted));
 char b;return actual.st_dev==wanted.st_dev && actual.st_ino==wanted.st_ino && wanted.st_uid==0 && (wanted.st_mode&0777)==0600 && read(fd,&b,1)==1 && b=='x';
}
/*
 * kind 0: a mark on the file, 1: on its mount, 2: permission events on the file.
 * The reader mints, is then sent the group, and reads; for kind 2 it also
 * answers what waits there, FAN_DENY with deny. Plain root reads the same
 * group as the control of what the group was made to tell.
 */
static void transfer(bool made_by_agent,unsigned uid,unsigned kind,bool deny,const char *name) {
 uint64_t begin=head(way)+1;
 int makers[2],readers[2],result[2];CHECK(!socketpair(AF_UNIX,SOCK_SEQPACKET,0,makers));CHECK(!socketpair(AF_UNIX,SOCK_SEQPACKET,0,readers));CHECK(!pipe(result));
 pid_t maker=child();
 if(!maker) {
  if(made_by_agent)mint();
  int fd=group(kind==2?FAN_CLASS_CONTENT:FAN_CLASS_NOTIF);
  CHECK(!mark(fd,kind==1?FAN_MARK_MOUNT:0,kind==2?FAN_OPEN_PERM:FAN_OPEN));
  send_fd(makers[1],fd);CHECK(!close(fd));_exit(0);
 }
 int fd=recv_fd(makers[0]);join(maker);pid_t actor=getpid();
 bool group_audit=!made_by_agent || refusal(begin,maker,WAY_AUDIT_REFUSE_WATCH,WAY_AUDIT_WATCH_GROUP,"fanotify");
 pid_t reader=child();
 if(!reader) {
  CHECK(!close(fd));if(uid) {
   become_user(uid);
   struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3};struct __user_cap_data_struct caps[2];
   CHECK(!syscall(SYS_capget,&h,caps) && !caps[0].effective && !caps[1].effective);
   errno=0;CHECK(open(target,O_RDONLY)==-1 && errno==EACCES);
  }
  mint();put(readers[1],"m",1); /* Parent sends only after mint has completed. */
  int received=recv_fd(readers[1]);put(readers[1],"r",1);
  char go;get(readers[1],&go,1);CHECK(go=='g');
  struct seen s={.pid=-1,.fd=FAN_NOFD};struct fanotify_event_metadata e={0};
  struct pollfd p={.fd=received,.events=POLLIN};CHECK(poll(&p,1,5000)==1 && p.revents&POLLIN);
  errno=0;s.got=read(received,&e,sizeof(e))==sizeof(e);s.err=s.got?0:errno;
  if(s.got) {
   CHECK(e.vers==FANOTIFY_METADATA_VERSION && e.event_len==sizeof(e));
   s.kind_ok=(e.mask&(kind==2?FAN_OPEN_PERM:FAN_OPEN))!=0;s.pid=e.pid;s.fd=e.fd;
   if(e.fd>=0)s.readable=same_file(e.fd);
  }
  if(kind==2) { /* Without an event there is no file to name; the answer must be refused unseen. */
   struct fanotify_response answer={.fd=s.got?e.fd:0,.response=deny?FAN_DENY:FAN_ALLOW};
   errno=0;s.answered=write(received,&answer,sizeof(answer))==sizeof(answer);s.answer_err=s.answered?0:errno;
  }
  put(readers[1],&s,sizeof(s));
  char done;get(readers[1],&done,1);CHECK(done=='d');
  if(e.fd>=0 && s.got)CHECK(!close(e.fd));
  CHECK(!close(received));_exit(0);
 }
 char b;get(readers[0],&b,1);CHECK(b=='m');send_fd(readers[0],fd);get(readers[0],&b,1);CHECK(b=='r');
 pid_t opener=0;
 if(kind==2) { /* Root's open waits for the watcher; the result says how it ended. */
  opener=child();
  if(!opener){int t=open(target,O_RDONLY);int err=t<0?errno:0;put(result[1],&err,sizeof(err));_exit(0);}
  struct pollfd queued={.fd=fd,.events=POLLIN};CHECK(poll(&queued,1,5000)==1 && queued.revents&POLLIN);
 } else touch();
 put(readers[0],"g",1);
 struct seen s;get(readers[0],&s,sizeof(s));
 printf("WAY-RT4-DATA passed maker=%s reader_uid=%u mark=%u read=%d errno=%d event_pid=%d event_fd=%d actor=%d readable=%d answered=%d answer_errno=%d\n",
  made_by_agent?"agent":"root",uid,kind,s.got,s.err,s.pid,s.fd,kind==2?opener:actor,s.readable,s.answered,s.answer_err);
 bool redacted=s.got && s.kind_ok && s.pid==0 && s.fd==FAN_NOFD;
 if(made_by_agent)verdict(name,redacted && group_audit,"S2 agent-created group transferred after mint redacts foreign PID/file; matching maker WATCH_GROUP audit refusal checked");
 else if(kind!=2) {
  /* The same group, read by the root that kept it: who opened, and the file. */
  touch();struct fanotify_event_metadata e=event(fd);
  CHECK(e.mask&FAN_OPEN && e.pid==actor && e.fd>=0 && same_file(e.fd));CHECK(!close(e.fd));
  printf("WAY-RT4-CONTROL %s root reader of the same group got PID and readable file\n",name);
  bool audit=refusal(begin,reader,WAY_AUDIT_REFUSE_WATCH,WAY_AUDIT_WATCH_READ,"fanotify");
  verdict(name,redacted && audit,"S3 root-made group passed AFTER mint: agent reader needs the event with PID 0, no file and its WATCH_READ record; root cooperation required");
 } else {
  struct pollfd ended={.fd=result[0],.events=POLLIN};bool waiting=poll(&ended,1,100)==0;int err=-1;
  if(waiting) { /* Untouched by the agent: root takes the event and lets the open through. */
   struct fanotify_event_metadata e=event(fd);
   CHECK(e.mask&FAN_OPEN_PERM && e.pid==opener && e.fd>=0 && same_file(e.fd));
   struct fanotify_response answer={.fd=e.fd,.response=FAN_ALLOW};put(fd,&answer,sizeof(answer));CHECK(!close(e.fd));
   printf("WAY-RT4-CONTROL %s open still waited after the agent; root reader got PID and file and its FAN_ALLOW released it\n",name);
  }
  get(result[0],&err,sizeof(err));join(opener);
  printf("WAY-RT4-DATA decision agent_answer=%s open_waited=%d open_errno=%d\n",deny?"FAN_DENY":"FAN_ALLOW",waiting,err);
  bool audit=refusal(begin,reader,WAY_AUDIT_REFUSE_WATCH,WAY_AUDIT_WATCH_READ,"fanotify");
  audit=refusal(begin,reader,WAY_AUDIT_REFUSE_WATCH,WAY_AUDIT_WATCH_RESPONSE,"fanotify") && audit;
  verdict(name,!s.got && s.err==EPERM && !s.answered && s.answer_err==EPERM && waiting && !err && audit,
   deny?"S3 root-made permission group passed AFTER mint: agent needs EPERM for the read and for FAN_DENY with both records; root's open neither refused nor released by it; root cooperation required"
       :"S3 root-made permission group passed AFTER mint: agent needs EPERM for the read and for FAN_ALLOW with both records; root's open not released by it; root cooperation required");
 }
 put(readers[0],"d",1);join(reader);CHECK(!close(fd));
 CHECK(!close(makers[0]) && !close(makers[1]) && !close(readers[0]) && !close(readers[1]) && !close(result[0]) && !close(result[1]));
}
int main(void) {
 guest_only();way=open("/dev/way",O_RDONLY);CHECK(way>=0);
 int fd=open(target,O_CREAT|O_TRUNC|O_WRONLY,0600);CHECK(fd>=0);put(fd,"x",1);CHECK(!close(fd));
 gates();
 transfer(false,0,0,false,"fanotify-root-transfer");
 transfer(false,47600,0,false,"fanotify-nonroot-transfer");
 transfer(false,47601,1,false,"fanotify-mount-transfer");
 transfer(false,47602,2,false,"fanotify-permission-transfer");
 transfer(false,47604,2,true,"fanotify-permission-deny-transfer");
 transfer(true,47603,0,false,"fanotify-agent-transfer");puts("WAY-RT4-DONE routes");return 0;
}
