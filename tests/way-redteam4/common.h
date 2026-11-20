/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef RT4_COMMON_H
#define RT4_COMMON_H
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <grp.h>
#include <linux/lsm.h>
#include <linux/way.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { \
 fprintf(stderr,"WAY-RT4-FAILED %s:%d %s errno=%d\n",__FILE_NAME__,__LINE__,#x,errno); \
 exit(1); } } while (0)
#define U64(x) ((uint64_t)(x))
static inline uint64_t ns(void) {
 struct timespec t; CHECK(!clock_gettime(CLOCK_MONOTONIC,&t));
 return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;
}
static inline void delay_ms(unsigned ms) {
 struct timespec t={.tv_sec=ms/1000,.tv_nsec=(ms%1000)*1000000};
 while(nanosleep(&t,&t)) CHECK(errno==EINTR);
}
static inline int op(unsigned operation, uint64_t rights) {
 struct {struct lsm_ctx ctx; struct way_op op;} a={
  .ctx={.id=LSM_ID_WAY,.len=sizeof(a),.ctx_len=sizeof(struct way_op)},
  .op={.op=operation,.rights=rights}};
 return syscall(SYS_lsm_set_self_attr,LSM_ATTR_CURRENT,&a,sizeof(a),0);
}
static inline struct way_principal principal(void) {
 unsigned char b[1024]={0}; uint32_t size=sizeof(b);
 CHECK(syscall(SYS_lsm_get_self_attr,LSM_ATTR_CURRENT,b,&size,0)>0);
 for (size_t at=0; at<size;) {
  struct lsm_ctx *c=(void *)(b+at);
  CHECK(c->len>=sizeof(*c) && c->len<=size-at);
  if(c->id==LSM_ID_WAY) {
   struct way_principal p; CHECK(c->ctx_len==sizeof(p));
   memcpy(&p,c->ctx,sizeof(p)); return p;
  }
  at+=c->len;
 }
 CHECK(false); return (struct way_principal){0};
}
static inline void become_user(unsigned uid) {
 CHECK(!setgroups(0,NULL));
 CHECK(!setresgid(uid,uid,uid)); CHECK(!setresuid(uid,uid,uid));
 CHECK(getuid()==uid && geteuid()==uid);
}
static inline void mint(void) {
 CHECK(!op(WAY_OP_MINT_AGENT,WAY_RIGHTS_ALL));
 struct way_principal p=principal(); CHECK(p.id && p.flags==WAY_PRINCIPAL_AGENT);
}
static inline pid_t child(void) {pid_t p=fork(); CHECK(p>=0);return p;}
static inline void join(pid_t p) {
 int s; CHECK(waitpid(p,&s,0)==p); CHECK(WIFEXITED(s) && !WEXITSTATUS(s));
}
static inline void put(int fd,const void *p,size_t n) {CHECK(write(fd,p,n)==(ssize_t)n);}
static inline void get(int fd,void *p,size_t n) {
 struct pollfd f={.fd=fd,.events=POLLIN}; CHECK(poll(&f,1,140000)==1);
 CHECK(read(fd,p,n)==(ssize_t)n);
}
static inline void send_fd(int sock,int fd) {
 char b='f',c[CMSG_SPACE(sizeof(fd))]={0};
 struct iovec i={&b,1}; struct msghdr m={.msg_iov=&i,.msg_iovlen=1,.msg_control=c,.msg_controllen=sizeof(c)};
 struct cmsghdr *h=CMSG_FIRSTHDR(&m); h->cmsg_level=SOL_SOCKET;
 h->cmsg_type=SCM_RIGHTS; h->cmsg_len=CMSG_LEN(sizeof(fd));
 memcpy(CMSG_DATA(h),&fd,sizeof(fd)); CHECK(sendmsg(sock,&m,0)==1);
}
static inline int recv_fd(int sock) {
 char b,c[CMSG_SPACE(sizeof(int))]={0}; int fd;
 struct iovec i={&b,1}; struct msghdr m={.msg_iov=&i,.msg_iovlen=1,.msg_control=c,.msg_controllen=sizeof(c)};
 CHECK(recvmsg(sock,&m,0)==1 && b=='f' && !(m.msg_flags&(MSG_CTRUNC|MSG_TRUNC)));
 struct cmsghdr *h=CMSG_FIRSTHDR(&m); CHECK(h && h->cmsg_level==SOL_SOCKET && h->cmsg_type==SCM_RIGHTS && h->cmsg_len==CMSG_LEN(sizeof(fd)));
 memcpy(&fd,CMSG_DATA(h),sizeof(fd)); CHECK(fd>=0); return fd;
}
static inline uint64_t head(int way) {
 struct way_audit_status s; CHECK(!ioctl(way,WAY_IOC_AUDIT_STATUS,&s));return s.head_seq;
}
/* No ring jumps accepted: each case reads only the interval it owns. */
static inline unsigned records(int way,uint64_t start,struct way_audit_entry *out,unsigned cap) {
 unsigned n=0; uint64_t end=head(way);
 while(start<=end) {
  unsigned count=(end-start+1>64)?64:(unsigned)(end-start+1);
  CHECK(n+count<=cap);
  struct way_audit_read r={.seq=start,.buf=(uintptr_t)(out+n),.count=count};
  CHECK(!ioctl(way,WAY_IOC_AUDIT_READ,&r)); CHECK(r.seq==start && r.count>0);
  n+=r.count; start+=r.count;
 }
 return n;
}
static inline void verdict(const char *id,bool ok,const char *detail) {
 printf("WAY-RT4-%s %s %s\n",ok?"HELD":"OPEN",id,detail);
}
static inline void guest_only(void) {
 CHECK(!access("/way/test.sh",R_OK)); CHECK(!access("/dev/way",R_OK));
 /* 280 s, inside the guest's 300 (run.sh): the timing cases may try three times. */
 setbuf(stdout,NULL); alarm(280);
}
#endif
