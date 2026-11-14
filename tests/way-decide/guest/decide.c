// SPDX-License-Identifier: GPL-3.0-or-later
/* Black-box tests, only run in the project QEMU guest. */
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <linux/way_decide.h>
#include <linux/way_engine.h>
#include "way_sys.h"
#include "wa_chain.h"
static const char *name;
static int fd;
#define CHECK(c) do { if (!(c)) { dprintf(1, "WAY-DECIDE FAILED %s:%d: %s errno=%d\n", name, __LINE__, #c, errno); _exit(1); } } while (0)
#define OK(c) CHECK((c) >= 0)
#define ERR(c,e) do { errno=0; long r_=(c); CHECK(r_ == -1 && errno == (e)); } while(0)
static uint64_t ns(void) { struct timespec t; OK(clock_gettime(CLOCK_MONOTONIC,&t)); return (uint64_t)t.tv_sec*1000000000+t.tv_nsec; }
static void nap(unsigned ms) { struct timespec t={.tv_nsec=(long)ms*1000000}; while(nanosleep(&t,&t) && errno==EINTR) {} }
static struct way_decide_call request(unsigned schema)
{
    struct way_decide_call c={.request={.schema=schema,.version=1,.count=3,.approved=7,.rule_choice=0}};
    c.request.deadline_ns=ns()+1000000000;
    /* Every trained model has a positive first or second weight. */
    for(unsigned i=0;i<3;i++) { c.request.state[i][0]=10*i; c.request.state[i][1]=10*i; }
    return c;
}
static int model(const char *path)
{
    int f=open(path,O_RDONLY); OK(f);
    struct stat st; OK(fstat(f,&st));
    void *bytes=malloc(st.st_size); CHECK(bytes);
    CHECK(read(f,bytes,st.st_size)==st.st_size); close(f);
    int engine=open("/dev/way-engine",O_RDWR); OK(engine);
    struct way_engine_load a={.data=(uintptr_t)bytes,.len=st.st_size};
    OK(ioctl(engine,WAY_ENGINE_LOAD,&a)); free(bytes); return engine;
}
static int binding(unsigned schema, int engine, unsigned authority, unsigned threshold)
{
    struct way_decide_bind b={.schema=schema,.version=1,.engine_fd=engine,.authority=authority,.threshold=threshold};
    return ioctl(fd,WAY_DECIDE_IOC_BIND,&b);
}
static void load(unsigned schema,const char *path,unsigned authority)
{
    int engine=model(path); OK(binding(schema,engine,authority,1)); close(engine);
}
static void check_audit(const struct way_decide_call *c)
{
    int f=wa_open(); OK(f); struct wa_view v; struct wa_report r;
    OK(wa_load(f,&v)); wa_check(&v,&r); CHECK(r.chain_ok && r.anchor_ok);
    const struct way_audit_entry *e=wa_find(&v,c->result.audit_seq); CHECK(e);
    CHECK(wa_kind(e)==WAY_AUDIT_DECISION);
    CHECK(le32toh(e->rec.pid)==(unsigned)getpid());
    struct way_principal p; OK(way_get(&p)); CHECK(le64toh(e->rec.subject.id)==p.id);
    CHECK(le16toh(e->rec.payload_len)==sizeof(struct way_decide_record));
    struct way_decide_record a; memcpy(&a,e->rec.payload,sizeof(a));
    CHECK(le32toh(a.schema)==c->request.schema && le32toh(a.approved)==c->request.approved);
    CHECK(le32toh(a.rule_choice)==c->request.rule_choice && le32toh(a.choice)==c->result.choice);
    CHECK(le32toh(a.model_choice)==c->result.model_choice && le32toh(a.reason)==c->result.reason);
    CHECK(le32toh(a.authority)==c->result.authority && le32toh(a.policy)==c->result.policy);
    CHECK(le32toh(a.confidence)==c->result.confidence && le64toh(a.model_id)==c->result.model_id);
    CHECK(le64toh(a.deadline_ns)==c->request.deadline_ns);
    wa_free(&v); close(f);
}
static void call(struct way_decide_call *c)
{
    OK(ioctl(fd,WAY_DECIDE_IOC_CALL,c));
    CHECK(c->result.choice<c->request.count && (c->request.approved & (1U<<c->result.choice)));
    CHECK(c->result.audit_seq); check_audit(c);
}
static void no_model(void)
{
    /* Fresh boot defaults must already be shadow. */
    struct way_decide_call c=request(1); call(&c);
    CHECK(c.result.reason==WAY_DECIDE_NO_MODEL && c.result.policy==WAY_DECIDE_SHADOW);
    CHECK(c.result.choice==c.request.rule_choice && c.result.authority==WAY_DECIDE_RULE);
}
static void schemas_shadow(void)
{
    const char *paths[]={"oom-trained.waym","sched-trained.waym","placement-trained.waym","compositor-trained.waym"};
    for(unsigned schema=1;schema<=4;schema++) {
        load(schema,paths[schema-1],WAY_DECIDE_SHADOW);
        struct way_decide_call c=request(schema); call(&c);
        CHECK(c.result.choice==0 && c.result.model_choice==2);
        CHECK(c.result.authority==WAY_DECIDE_RULE && c.result.reason==WAY_DECIDE_SHADOWED);
    }
}
static void advise_inside_set(void)
{
    load(1,"oom-trained.waym",WAY_DECIDE_ADVISE);
    struct way_decide_call c=request(1); c.request.approved=5; call(&c);
    CHECK(c.result.choice==2 && c.result.authority==WAY_DECIDE_ADVISE);
}
static void unsafe_model_answer(void)
{
    load(1,"oom-trained.waym",WAY_DECIDE_ADVISE);
    struct way_decide_call c=request(1); c.request.approved=1; call(&c);
    CHECK(c.result.choice==0 && c.result.model_choice==2 && c.result.reason==WAY_DECIDE_OUTSIDE);
}
static void abstain(void)
{
    int engine=model("oom-trained.waym"); OK(binding(1,engine,WAY_DECIDE_ADVISE,65535)); close(engine);
    struct way_decide_call c=request(1); call(&c);
    CHECK(c.result.reason==WAY_DECIDE_ABSTAIN && c.result.choice==0);
    c=request(1); memset(c.request.state,0,sizeof(c.request.state)); call(&c);
    CHECK(c.result.reason==WAY_DECIDE_ABSTAIN && c.result.model_choice==WAY_DECIDE_NONE);
}
static void expired(void)
{
    struct way_decide_call c=request(1); c.request.deadline_ns=ns(); call(&c);
    CHECK(c.result.reason==WAY_DECIDE_TIMEOUT && c.result.choice==0);
}
static void in_flight_deadline(void)
{
    load(1,"stress.waym",WAY_DECIDE_ADVISE);
    struct way_decide_call c=request(1); c.request.count=32;
    uint64_t start=ns(); c.request.deadline_ns=start+1000000; call(&c);
    CHECK(c.result.reason==WAY_DECIDE_TIMEOUT && c.result.choice==0);
    CHECK(ns()-start<500000000); /* scheduling slack; never a hard-real-time claim */
}
static void immutable_binding(void)
{
    int engine=model("oom-trained.waym"); OK(binding(1,engine,WAY_DECIDE_ADVISE,1));
    OK(ioctl(engine,WAY_ENGINE_UNLOAD));
    struct way_decide_call c=request(1); call(&c); CHECK(c.result.choice==2);
    int file=open("stress.waym",O_RDONLY); OK(file); struct stat st; OK(fstat(file,&st));
    void *bytes=malloc(st.st_size); CHECK(bytes); CHECK(read(file,bytes,st.st_size)==st.st_size); close(file);
    struct way_engine_load a={.data=(uintptr_t)bytes,.len=st.st_size}; OK(ioctl(engine,WAY_ENGINE_LOAD,&a)); free(bytes); close(engine);
    uint64_t bound=c.result.model_id; c=request(1); call(&c);
    CHECK(c.result.choice==2 && c.result.model_id==bound);
}
static void bad_binding_preserves_model(void)
{
    load(1,"oom-trained.waym",WAY_DECIDE_ADVISE);
    int wrong=model("sectel.waym"); ERR(binding(1,wrong,WAY_DECIDE_ADVISE,1),EINVAL); close(wrong);
    int empty=open("/dev/way-engine",O_RDWR); OK(empty); ERR(binding(1,empty,WAY_DECIDE_ADVISE,1),ENODATA); close(empty);
    ERR(binding(1,fd,WAY_DECIDE_ADVISE,1),EBADF);
    struct way_decide_call c=request(1); call(&c); CHECK(c.result.choice==2);
}
static void unbind(void)
{
    OK(binding(1,-1,WAY_DECIDE_SHADOW,1)); struct way_decide_call c=request(1); call(&c);
    CHECK(c.result.choice==0 && c.result.reason==WAY_DECIDE_NO_MODEL && c.result.model_id==0);
}
static void malformed(void)
{
    struct way_decide_call c=request(1); c.request.approved=0; ERR(ioctl(fd,WAY_DECIDE_IOC_CALL,&c),EINVAL);
    c=request(1); c.request.rule_choice=31; ERR(ioctl(fd,WAY_DECIDE_IOC_CALL,&c),EINVAL);
    c=request(1); c.request.count=33; ERR(ioctl(fd,WAY_DECIDE_IOC_CALL,&c),EINVAL);
    c=request(1); c.request.flags=1; ERR(ioctl(fd,WAY_DECIDE_IOC_CALL,&c),EINVAL);
    c=request(5); ERR(ioctl(fd,WAY_DECIDE_IOC_CALL,&c),EINVAL);
    c=request(1); c.request.version=2; ERR(ioctl(fd,WAY_DECIDE_IOC_CALL,&c),EINVAL);
    c=request(1); c.request.deadline_ns=ns()+6000000000ULL; ERR(ioctl(fd,WAY_DECIDE_IOC_CALL,&c),EINVAL);
    c=request(3); c.request.count=2; ERR(ioctl(fd,WAY_DECIDE_IOC_CALL,&c),EINVAL);
    ERR(ioctl(fd,WAY_DECIDE_IOC_CALL,(void *)1),EFAULT);
    ERR(ioctl(fd,_IO(0xBF,77),0),ENOTTY);
}
static void no_decide_right(void)
{
    OK(way_drop(WAY_RIGHTS_ALL & ~WAY_RIGHT_DECIDE));
    struct way_decide_call c=request(1); ERR(ioctl(fd,WAY_DECIDE_IOC_CALL,&c),EPERM);
    int probe=open("/dev/way-decide-probe",O_RDWR); OK(probe);
    ERR(ioctl(probe,WAY_DECIDE_IOC_CALL,&c),EPERM); close(probe);
}
static void agent_decide_only(void)
{
    /* The inherited descriptor cannot carry MODEL_ADMIN authority. */
    OK(way_drop(WAY_RIGHT_DECIDE|WAY_RIGHT_AUDIT_READ));
    ERR(binding(1,-1,WAY_DECIDE_ADVISE,1),EPERM);
    struct way_decide_call c=request(1); call(&c);
}
static void kernel_interface(void)
{
    load(1,"oom-trained.waym",WAY_DECIDE_ADVISE);
    int probe=open("/dev/way-decide-probe",O_RDWR); OK(probe);
    struct way_decide_call c=request(1); OK(ioctl(probe,WAY_DECIDE_IOC_CALL,&c));
    CHECK(c.result.choice==2); check_audit(&c); close(probe);
}
static atomic_int started;
static struct way_decide_call slow;
static int slow_ret;
static void *running(void *ignored)
{
    (void)ignored; atomic_store(&started,1); slow_ret=ioctl(fd,WAY_DECIDE_IOC_CALL,&slow); return NULL;
}
static void caught(int sig) { (void)sig; }
static void interrupted(void)
{
    load(1,"stress.waym",WAY_DECIDE_ADVISE); slow=request(1); slow.request.count=32;
    struct sigaction action={.sa_handler=caught}; OK(sigaction(SIGUSR1,&action,NULL));
    pthread_t t; CHECK(!pthread_create(&t,NULL,running,NULL)); while(!atomic_load(&started)) {}
    nap(5); CHECK(!pthread_kill(t,SIGUSR1)); CHECK(!pthread_join(t,NULL));
    CHECK(slow_ret==0 && slow.result.reason==WAY_DECIDE_INTERRUPTED && slow.result.choice==0);
    check_audit(&slow);
}
static void queued_deadline(void)
{
    load(1,"stress.waym",WAY_DECIDE_ADVISE); slow=request(1); slow.request.count=32;
    pthread_t t; CHECK(!pthread_create(&t,NULL,running,NULL)); while(!atomic_load(&started)) {}
    nap(5); struct way_decide_call c=request(1); c.request.deadline_ns=ns()+1000000; call(&c);
    CHECK(c.result.reason==WAY_DECIDE_TIMEOUT); CHECK(!pthread_join(t,NULL)); CHECK(slow_ret==0);
}
static void audit_backpressure(void)
{
    OK(binding(1,-1,WAY_DECIDE_SHADOW,1)); int hit=0;
    for(unsigned i=0;i<150;i++) {
        struct way_decide_call c=request(1); int r=ioctl(fd,WAY_DECIDE_IOC_CALL,&c);
        if(r<0) { CHECK(errno==EAGAIN); CHECK(c.result.choice==0 && c.result.reason==WAY_DECIDE_AUDIT_FAILED && !c.result.audit_seq); hit=1; break; }
        CHECK(c.result.audit_seq);
    }
    CHECK(hit);
    /* A denied administrative update must leave the binding unchanged. */
    ERR(binding(1,-1,WAY_DECIDE_ADVISE,1),EAGAIN);
}
int main(void)
{
    struct { const char *name; void (*run)(void); } cases[]={
        {"default_shadow_no_model",no_model}, {"all_four_schemas_shadow",schemas_shadow},
        {"advice_inside_safe_set",advise_inside_set}, {"unsafe_model_falls_back",unsafe_model_answer},
        {"abstain_and_confidence",abstain}, {"expired_deadline",expired},
        {"in_flight_deadline",in_flight_deadline}, {"immutable_binding",immutable_binding},
        {"bad_binding_preserves_model",bad_binding_preserves_model}, {"unbind_fallback",unbind},
        {"malformed_requests",malformed}, {"missing_decide",no_decide_right},
        {"agent_decide_only",agent_decide_only}, {"kernel_interface",kernel_interface},
        {"interrupted_engine_fallback",interrupted}, {"queued_deadline",queued_deadline},
        {"audit_backpressure",audit_backpressure},
    };
    for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);i++) {
        name=cases[i].name; pid_t p=fork(); OK(p);
        if(!p) { OK(way_mint_agent(WAY_RIGHTS_ALL)); fd=open("/dev/way-decide",O_RDWR); OK(fd); cases[i].run(); close(fd); _exit(0); }
        int status; CHECK(waitpid(p,&status,0)==p); CHECK(WIFEXITED(status) && WEXITSTATUS(status)==0);
        printf("WAY-DECIDE ok %s\n",name); fflush(stdout);
    }
    printf("WAY-DECIDE PASS %zu cases\n",sizeof(cases)/sizeof(cases[0])); return 0;
}
