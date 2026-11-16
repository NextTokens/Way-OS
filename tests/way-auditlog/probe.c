/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include <linux/lsm.h>
#include <linux/way.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static void die(const char *s) { perror(s); exit(1); }
static void principal(unsigned op, unsigned long rights)
{
    struct { struct lsm_ctx ctx; struct way_op op; } b = {
        .ctx={.id=LSM_ID_WAY,.ctx_len=sizeof(struct way_op)},
        .op={.op=op,.rights=rights},
    };
    b.ctx.len=sizeof b;
    if (syscall(__NR_lsm_set_self_attr,LSM_ATTR_CURRENT,&b,sizeof b,0)) die("principal");
}
static int device(void) { int fd=open("/dev/way",O_RDONLY); if(fd<0)die("way"); return fd; }
static void emit(int fd, const char *label, unsigned count, int flood)
{
    unsigned dropped=0;
    for(unsigned i=0;i<count;i++) {
        struct way_audit_emit e={0};
        e.len=snprintf((char *)e.payload,sizeof e.payload,"auditlog-test:%s:%u",label,i);
        if(ioctl(fd,WAY_IOC_AUDIT_EMIT,&e)) {
            if(flood && errno==EAGAIN) dropped++; else die("emit");
        }
    }
    if(flood) printf("WAY-AUDITLOG flood attempted=%u dropped=%u\n",count,dropped);
}
static void joined(pid_t pid) { int status; if(waitpid(pid,&status,0)!=pid || !WIFEXITED(status)||WEXITSTATUS(status)) exit(1); }
int main(int argc,char **argv)
{
    if(argc<2 || access("/way/payload/test.sh",R_OK)) return 2; /* guest only */
    if(!strcmp(argv[1],"many") || !strcmp(argv[1],"flood")) {
        /* many <count> [first batch]: a later call in the same boot names the
         * batch to start at, so it acts for users the earlier ones did not use. */
        unsigned remaining=strtoul(argv[2],NULL,10), batch=argc>3?strtoul(argv[3],NULL,10):0;
        int flood=!strcmp(argv[1],"flood");
        while(remaining) {
            unsigned n=flood?remaining:(remaining<70?remaining:70);
            pid_t pid=fork(); if(pid<0)die("fork");
            if(!pid) {
                /* The agents of one user share one audit pool: to wrap the
                 * ring, each batch acts for a user of its own (real uid). */
                if(!flood && setresuid(62000+batch,0,0))die("uid");
                principal(WAY_OP_MINT_AGENT,WAY_RIGHT_AUDIT_WRITE);
                char label[64]; snprintf(label,sizeof label,"batch-%u",batch);
                emit(device(),label,n,flood); exit(0);
            }
            joined(pid); remaining-=n; batch++; if(!flood)usleep(100000);
        }
    } else if(!strcmp(argv[1],"emit")) { emit(device(),argv[2],1,0);
    } else if(!strcmp(argv[1],"rights")) {
        int fd=device();
        struct way_peer p={.pidfd=syscall(SYS_pidfd_open,atoi(argv[2]),0)};
        if(p.pidfd<0 || ioctl(fd,WAY_IOC_PEER,&p) || p.principal.rights!=WAY_RIGHT_AUDIT_READ || p.principal.flags)die("collector rights");
        puts("WAY-AUDITLOG PASS collector holds exactly AUDIT_READ");
    } else if(!strcmp(argv[1],"deny")) {
        for(int agent=0;agent<2;agent++) {
            pid_t pid=fork(); if(pid<0)die("fork");
            if(!pid) {
                if(setgid(61111)||setuid(61111))die("uid");
                principal(agent?WAY_OP_MINT_AGENT:WAY_OP_DROP,0);
                if(open(argv[2],O_WRONLY|O_APPEND)>=0 || errno!=EACCES)die("write was not refused");
                if(!unlink(argv[2]) || errno!=EACCES)die("unlink was not refused");
                exit(0);
            }
            joined(pid);
        }
        puts("WAY-AUDITLOG PASS ordinary user and agent cannot write or unlink log");
    } else if(!strcmp(argv[1],"status")) {
        struct way_audit_status s;
        if(ioctl(device(),WAY_IOC_AUDIT_STATUS,&s))die("status");
        printf("head=%llu oldest=%llu anchored=%llu anchors=%llu dropped=%llu unstated=%llu\n",(unsigned long long)s.head_seq,(unsigned long long)s.oldest_seq,(unsigned long long)s.anchored_seq,(unsigned long long)s.anchor_count,(unsigned long long)s.dropped,(unsigned long long)s.dropped_unstated);
    } else return 2;
    return 0;
}
