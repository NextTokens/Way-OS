/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "common.h"
#include <pthread.h>
static int way, ready[2], release_thread[2];
static void *worker(void *unused) {
 (void)unused; pid_t tid=syscall(SYS_gettid); put(ready[1],&tid,sizeof(tid));
 char b; get(release_thread[0],&b,1);return NULL;
}
static bool query(int fd,const struct way_principal *p,int error) {
 struct way_peer q={.pidfd=fd}; memset(&q.principal,0xa5,sizeof(q.principal));
 struct way_peer before=q; errno=0;int rc=ioctl(way,WAY_IOC_PEER,&q),e=errno;
 printf("WAY-RT4-DATA peer caller=%d uid=%u fd=%d rc=%d errno=%d\n",getpid(),getuid(),fd,rc,e);
 if(error) return rc==-1 && e==error && !memcmp(&q,&before,sizeof(q));
 return !rc && !memcmp(&q.principal,p,sizeof(*p));
}
int main(void) {
 guest_only(); way=open("/dev/way",O_RDONLY);CHECK(way>=0);
 int channel[2], foreign_release[2]; CHECK(!socketpair(AF_UNIX,SOCK_SEQPACKET,0,channel));
 CHECK(!pipe(foreign_release));
 pid_t foreign=child();
 if(!foreign) {
  become_user(47001); mint();
  struct way_principal p=principal(); put(channel[1],&p,sizeof(p));
  char b;get(foreign_release[0],&b,1);_exit(0);
 }
 struct way_principal other; get(channel[0],&other,sizeof(other));
 int ffd=syscall(SYS_pidfd_open,foreign,0); CHECK(ffd>=0);
 CHECK(query(ffd,&other,0)); /* Same descriptor works for the root service. */
 pid_t caller=child();
 if(!caller) {
  become_user(47001); mint(); struct way_principal own=principal();
  CHECK(own.id!=other.id && own.acts_for==other.acts_for);
  int hold[2];CHECK(!pipe(hold));pid_t sibling=child();
  if(!sibling) {char b;get(hold[0],&b,1);_exit(0);}
  int ownfd=syscall(SYS_pidfd_open,sibling,0);CHECK(ownfd>=0);
  bool allowed=query(ownfd,&own,0), refused=query(ffd,NULL,EACCES);
  verdict("peer-nonroot",allowed && refused,"S2 own inherited principal vs distinct agent of same uid; failures leave output unchanged");
  put(hold[1],"x",1);join(sibling);CHECK(!close(ownfd));_exit(0);
 }
 join(caller);
 int plain_release[2];CHECK(!pipe(plain_release));pid_t plain=child();
 if(!plain){become_user(47001);struct way_principal p=principal();put(channel[1],&p,sizeof(p));char b;get(plain_release[0],&b,1);_exit(0);}
 struct way_principal plain_principal;get(channel[0],&plain_principal,sizeof(plain_principal));
 CHECK(!plain_principal.id && !plain_principal.flags && plain_principal.acts_for==47001);
 int plainfd=syscall(SYS_pidfd_open,plain,0);CHECK(plainfd>=0 && query(plainfd,&plain_principal,0));
 for(unsigned different=0;different<2;different++) {
  caller=child();if(!caller) {
   become_user(different?47002:47001);
   /* Both peers have id zero here: this isolates acts_for, rather than
    * accidentally testing only distinct minted IDs again. */
   bool uid_boundary=query(plainfd,different?NULL:&plain_principal,different?EACCES:0);
   if(different)mint();
   struct way_principal own=principal();CHECK(own.acts_for==(different?47002U:47001U));
   CHECK(different?own.id!=0:(!own.id && !own.flags));
   int self=syscall(SYS_pidfd_open,getpid(),0);CHECK(self>=0);
   bool allowed=query(self,&own,0),refused=query(ffd,NULL,EACCES);
   verdict(different?"peer-different-uid":"peer-unminted",allowed && refused && uid_boundary,
    "S2 non-root self principal accepted; foreign agent EACCES; id-zero peers isolate UID match/mismatch; unchanged error output and root control");
   CHECK(!close(self));_exit(0);
  }
  join(caller);
 }
 put(plain_release[1],"x",1);join(plain);CHECK(!close(plainfd));
 put(foreign_release[1],"x",1);join(foreign);CHECK(!close(ffd));
 CHECK(!pipe(ready) && !pipe(release_thread));pthread_t t;
 CHECK(!pthread_create(&t,NULL,worker,NULL));pid_t tid;get(ready[0],&tid,sizeof(tid));
 CHECK(tid!=getpid());int thread=syscall(SYS_pidfd_open,tid,O_EXCL);CHECK(thread>=0);
 int process=syscall(SYS_pidfd_open,getpid(),0);CHECK(process>=0);
 struct {struct file_handle h;unsigned char data[128];} h={0};int mid;
 h.h.handle_bytes=sizeof(h.data);CHECK(!name_to_handle_at(process,"",&h.h,&mid,AT_EMPTY_PATH));
 int decoded_process=open_by_handle_at(process,&h.h,O_CLOEXEC);CHECK(decoded_process>=0);
 struct way_principal own=principal();CHECK(query(decoded_process,&own,0));
 h.h.handle_bytes=sizeof(h.data);CHECK(!name_to_handle_at(thread,"",&h.h,&mid,AT_EMPTY_PATH));
 int decoded=open_by_handle_at(process,&h.h,O_EXCL|O_CLOEXEC);CHECK(decoded>=0);
 CHECK((fcntl(decoded,F_GETFL)&O_EXCL)!=0);
 bool live=query(decoded,NULL,EINVAL);
 put(release_thread[1],"x",1);CHECK(!pthread_join(t,NULL));
 bool dead=query(decoded,NULL,EINVAL);
 verdict("peer-thread-handle",live && dead,"S2 decoded nonleader PIDFD_THREAD refused live and exited; decoded process control accepted");
 CHECK(!close(decoded) && !close(decoded_process) && !close(process) && !close(thread));
 puts("WAY-RT4-DONE peer");return 0;
}
