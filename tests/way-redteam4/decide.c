/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "common.h"
#include <linux/way_decide.h>
#include <linux/way_engine.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/mount.h>
#define WORKERS 7
#define ROUNDS 32
struct answer {int rc,error;struct way_decide_result result;uint64_t begin,end;};
struct slot {_Atomic unsigned go,done;_Atomic int tid;unsigned rows;struct answer a;};
struct shared {struct slot slots[WORKERS];_Atomic bool stop;};
static struct shared *shared;
static int decide,engine;
static void file_write(const char *name,const char *data) {
 char path[256];CHECK(snprintf(path,sizeof(path),"/tmp/rt4-trace/%s",name)>0);
 int fd=open(path,O_WRONLY|O_TRUNC);CHECK(fd>=0);
 size_t done=0,len=strlen(data);
 while(done<len) {
  ssize_t n=write(fd,data+done,len-done);
  if(n<=0)fprintf(stderr,"WAY-RT4-DATA write %s rc=%zd errno=%d\n",name,n,errno);
  CHECK(n>0 && (size_t)n<=len-done);done+=n;
 }
 CHECK(!close(fd));
}
static char *file_read(const char *path) {
 int fd=open(path,O_RDONLY);CHECK(fd>=0);size_t used=0,cap=1<<20;char *b=malloc(cap);CHECK(b);
 for(;;){ssize_t n=read(fd,b+used,cap-used-1);CHECK(n>=0);if(!n)break;used+=n;if(used+1>=cap){fprintf(stderr,"WAY-RT4-DATA oversized read %s prefix=%.300s\n",path,b);CHECK(false);}}
 b[used]=0;CHECK(!close(fd));return b;
}
static void trace_setup(void) {
 CHECK(!mkdir("/tmp/rt4-trace",0755));CHECK(!mount("tracefs","/tmp/rt4-trace","tracefs",0,""));
 file_write("tracing_on","0");
 /* The engine's Rust entry is notrace. Its one C scratch-lock attempt per
  * decision is traceable; the parent symbol identifies run_loaded exactly. */
 file_write("set_ftrace_filter","mutex_trylock\nschedule_timeout\n");
 char *filter=file_read("/tmp/rt4-trace/set_ftrace_filter");
 CHECK(strstr(filter,"mutex_trylock") && strstr(filter,"schedule_timeout") && !strstr(filter,"all functions"));free(filter);
 file_write("current_tracer","function");
 file_write("trace","\n");file_write("tracing_on","1");
}
static unsigned traced(int *tids,unsigned cap) {
 char *trace=file_read("/tmp/rt4-trace/trace"),*save=NULL;unsigned n=0;
 for(char *line=strtok_r(trace,"\n",&save);line;line=strtok_r(NULL,"\n",&save)) {
  if(!strstr(line,"mutex_trylock <-") || !strstr(line,"run_loaded") || !strstr(line,"way_engine"))continue;
  char *cpu=strchr(line,'[');CHECK(cpu);char *dash=cpu;
  while(dash>line && *dash!='-')dash--;
  int tid;CHECK(*dash=='-' && sscanf(dash+1,"%d",&tid)==1);CHECK(n<cap);tids[n++]=tid;
 }
 free(trace);return n;
}
static struct answer ask(unsigned rows) {
 struct way_decide_call c={.request={.schema=WAY_DECIDE_OOM,.version=1,.count=rows,
  .approved=rows==32?UINT32_MAX:3,.rule_choice=rows/2}};
 for(unsigned i=0;i<rows;i++)c.request.state[i][0]=i+1;
 struct answer a={.begin=ns()};c.request.deadline_ns=a.begin+5000000000ULL;
 errno=0;a.rc=ioctl(decide,WAY_DECIDE_IOC_CALL,&c);a.error=a.rc?errno:0;a.end=ns();a.result=c.result;return a;
}
static bool model(struct answer a,unsigned choice,uint64_t id) {
 return !a.rc && a.result.reason==WAY_DECIDE_MODEL && a.result.choice==choice && a.result.model_choice==choice && a.result.audit_seq && a.result.model_id==id;
}
static void load(const char *path) {
 int fd=open(path,O_RDONLY);CHECK(fd>=0);struct stat s;CHECK(!fstat(fd,&s));
 CHECK(s.st_size>0 && s.st_size<=WAY_ENGINE_MAX_BYTES);void *b=mmap(NULL,s.st_size,PROT_READ,MAP_PRIVATE,fd,0);CHECK(b!=MAP_FAILED);
 struct way_engine_load l={.data=(uintptr_t)b,.len=s.st_size};CHECK(!ioctl(engine,WAY_ENGINE_LOAD,&l));
 CHECK(!munmap(b,s.st_size) && !close(fd));
}
static void bind_model(int fd) {
 struct way_decide_bind b={.schema=WAY_DECIDE_OOM,.version=1,.engine_fd=fd,.authority=WAY_DECIDE_ADVISE,.threshold=1};
 CHECK(!ioctl(decide,WAY_DECIDE_IOC_BIND,&b));
}
static void *worker(void *arg) {
 struct slot *s=arg;atomic_store(&s->tid,syscall(SYS_gettid));unsigned previous=0;
 while(!atomic_load(&shared->stop)) {
  unsigned go=atomic_load(&s->go);
  if(go==previous){delay_ms(1);continue;}
  s->a=ask(s->rows);previous=go;atomic_store(&s->done,go);
 }
 return NULL;
}
static bool queued(struct slot *s) {
 char marker[40];snprintf(marker,sizeof(marker),"-%d ",atomic_load(&s->tid));
 char *trace=file_read("/tmp/rt4-trace/trace"),*save=NULL;bool found=false;
 for(char *line=strtok_r(trace,"\n",&save);line;line=strtok_r(NULL,"\n",&save))
  if(strstr(line,marker) && strstr(line,"schedule_timeout <-") && strstr(line,"way_decide_main6decide"))found=true;
 free(trace);return found;
}
static bool wait_queue(struct slot *s,unsigned round) {
 uint64_t end=ns()+1000000000ULL;
 while(ns()<end && atomic_load(&s->done)!=round) {if(queued(s))return true;delay_ms(1);}
 return false;
}
static void wait_done(struct slot *s,unsigned round) {
 uint64_t end=ns()+6000000000ULL;while(atomic_load(&s->done)!=round){CHECK(ns()<end);delay_ms(1);}
}
static void start_call(unsigned i,unsigned round) {atomic_store(&shared->slots[i].go,round);}
static void lifecycle(bool replace) {
 pthread_t threads[3];for(unsigned i=0;i<3;i++) {
  shared->slots[i].rows=32;CHECK(!pthread_create(&threads[i],NULL,worker,&shared->slots[i]));
 }
 struct answer base=ask(32);CHECK(model(base,31,base.result.model_id));uint64_t old=base.result.model_id;
 printf("WAY-RT4-CONTROL decide old_model=%"PRIu64" baseline_ms=%"PRIu64" winner=31\n",old,(base.end-base.begin)/1000000);
 file_write("trace","\n");start_call(0,1);
 int trace[16];uint64_t limit=ns()+1000000000ULL;
 while(!traced(trace,16)){if(ns()>=limit){char *b=file_read("/tmp/rt4-trace/trace");printf("WAY-RT4-DATA trace-prefix %.1500s\n",b);free(b);CHECK(false);}delay_ms(1);}
 CHECK(trace[0]==atomic_load(&shared->slots[0].tid));
 start_call(1,1);bool q1=wait_queue(&shared->slots[1],1);
 start_call(2,1);bool q2=wait_queue(&shared->slots[2],1);
 uint64_t mutation_begin=ns();
 CHECK(!ioctl(engine,WAY_ENGINE_UNLOAD));
 if(replace){load("replacement.waym");bind_model(engine);}else bind_model(-1);
 uint64_t mutation_end=ns();
 for(unsigned i=0;i<3;i++)wait_done(&shared->slots[i],1);
 bool old_ok=true,overlap=q1 && q2;
 for(unsigned i=0;i<3;i++) {
  struct answer a=shared->slots[i].a;old_ok=old_ok && model(a,31,old);
  overlap=overlap && a.begin<mutation_begin && a.end>mutation_end;
  printf("WAY-RT4-DATA lifecycle caller=%u rc=%d errno=%d reason=%u choice=%u model=%"PRIu64" begin=%"PRIu64" end=%"PRIu64" mutation=%"PRIu64",%"PRIu64"\n",i,a.rc,a.error,a.result.reason,a.result.choice,U64(a.result.model_id),a.begin,a.end,mutation_begin,mutation_end);
 }
 struct answer next=ask(2);bool recovered;
 if(replace)recovered=model(next,0,next.result.model_id) && next.result.model_id!=old;
 else recovered=!next.rc && next.result.reason==WAY_DECIDE_NO_MODEL && !next.result.model_id && next.result.choice==1 && next.result.audit_seq;
 /* Reload after removal so this checks the queue still accepts actual inference. */
 if(!replace){load("replacement.waym");bind_model(engine);next=ask(2);recovered=recovered && model(next,0,next.result.model_id) && next.result.model_id!=old;}
 atomic_store(&shared->stop,true);for(unsigned i=0;i<3;i++)CHECK(!pthread_join(threads[i],NULL));
 if(!overlap)printf("WAY-RT4-NOTRUN decide-%s observed overlap missing q1=%d q2=%d\n",replace?"replace":"unload",q1,q2);
 else verdict(replace?"decide-replace":"decide-unload",old_ok && recovered,"S2 engine entry traced and two waiters observed before mutation; old snapshots complete, new admission and queue recovery checked");
}
static void fairness(void) {
 struct answer base=ask(32);CHECK(model(base,31,base.result.model_id));uint64_t id=base.result.model_id;
 pid_t children[4];
 children[0]=child();if(!children[0]) {
  become_user(47400);mint();pthread_t t[4];
  for(unsigned i=0;i<4;i++){shared->slots[i].rows=32;CHECK(!pthread_create(&t[i],NULL,worker,&shared->slots[i]));}
  for(unsigned i=0;i<4;i++)CHECK(!pthread_join(t[i],NULL));
  _exit(0);
 }
 for(unsigned i=1;i<4;i++){children[i]=child();if(!children[i]){become_user(47400+i);mint();shared->slots[i+3].rows=2;worker(&shared->slots[i+3]);_exit(0);}}
 uint64_t limit=ns()+5000000000ULL;
 for(unsigned i=0;i<WORKERS;i++)while(!atomic_load(&shared->slots[i].tid)){CHECK(ns()<limit);delay_ms(1);}
 const unsigned order[WORKERS]={0,1,4,2,5,3,6};
 bool all=true,observed=true;unsigned counts[WORKERS]={0};uint64_t maximum[WORKERS]={0},begin=ns();
 for(unsigned round=1;round<=ROUNDS;round++) {
  file_write("trace","\n");start_call(0,round);int tids[16];limit=ns()+1000000000ULL;
  while(!traced(tids,16)){CHECK(ns()<limit);delay_ms(1);}
  CHECK(tids[0]==atomic_load(&shared->slots[0].tid));
  for(unsigned j=1;j<WORKERS;j++){start_call(order[j],round);observed=wait_queue(&shared->slots[order[j]],round) && observed;}
  for(unsigned i=0;i<WORKERS;i++)wait_done(&shared->slots[i],round);
  unsigned n=traced(tids,16);bool fifo=n==WORKERS;
  if(n==WORKERS)for(unsigned j=0;j<WORKERS;j++)fifo=fifo && tids[j]==atomic_load(&shared->slots[order[j]].tid);
  all=all && fifo;
  for(unsigned i=0;i<WORKERS;i++) {
   struct answer a=shared->slots[i].a;bool served=model(a,i<4?31:1,id);all=all && served;
   if(served)counts[i]++;
   uint64_t latency=a.end-a.begin;if(latency>maximum[i])maximum[i]=latency;
   if(!served)printf("WAY-RT4-DATA fairness refused round=%u caller=%u rc=%d errno=%d reason=%u\n",round,i,a.rc,a.error,a.result.reason);
  }
  printf("WAY-RT4-DATA fifo round=%u entries=%u order=%d\n",round,n,fifo);
 }
 atomic_store(&shared->stop,true);for(unsigned i=0;i<4;i++)join(children[i]);
 for(unsigned i=0;i<WORKERS;i++)printf("WAY-RT4-DATA fairness caller=%u rows=%u served=%u max_ms=%"PRIu64"\n",i,shared->slots[i].rows,counts[i],maximum[i]/1000000);
 printf("WAY-RT4-DATA sustained rounds=%u elapsed_ms=%"PRIu64"\n",ROUNDS,(ns()-begin)/1000000);
 if(!observed)puts("WAY-RT4-NOTRUN decide-fifo observed at least one call complete before its queue wait could be sampled");
 else verdict("decide-fifo",all,"S2 32 mixed-load rounds: four heavy same-principal threads and three light principals; traced engine entry order equals observed FIFO admission, only MODEL counts as served");
}
int main(int argc,char **argv) {
 guest_only();CHECK(argc==2);decide=open("/dev/way-decide",O_RDWR);engine=open("/dev/way-engine",O_RDWR);CHECK(decide>=0 && engine>=0);
 shared=mmap(NULL,sizeof(*shared),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);CHECK(shared!=MAP_FAILED);
 load("heavy.waym");bind_model(engine);trace_setup();
 if(!strcmp(argv[1],"fifo"))fairness();else {CHECK(!strcmp(argv[1],"replace") || !strcmp(argv[1],"unload"));lifecycle(!strcmp(argv[1],"replace"));}
 file_write("tracing_on","0");file_write("current_tracer","nop");CHECK(!umount("/tmp/rt4-trace"));
 printf("WAY-RT4-DONE decide-%s\n",argv[1]);return 0;
}
