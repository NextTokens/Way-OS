// SPDX-License-Identifier: GPL-3.0-or-later
/* Black-box tests: this binary runs only inside tools/run-vm.sh's guest. */
#include <dirent.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <linux/fiemap.h>
#include <linux/fs.h>
#include <linux/fsverity.h>
#include <linux/keyctl.h>
#include <linux/way_store.h>
#include <linux/way_decide.h>
#include "common.h"
#include "way_sys.h"
#include "wa_chain.h"

static const char *test_name = "setup";
static int control;
#define CHECK(c) do { if (!(c)) { dprintf(1, "WAY-STORE FAILED %s:%d: %s errno=%d (%s)\n", test_name, __LINE__, #c, errno, strerror(errno)); _exit(1); } } while (0)
#define OK(c) CHECK((c) >= 0)
#define ERR(c,e) do { errno=0; long r_=(long)(c); CHECK(r_ == -1 && errno == (e)); } while (0)
#define MIB (1024UL * 1024)

static void putfile(const char *path, const char *text)
{
    int fd=open(path,O_WRONLY); OK(fd);
    CHECK(write(fd,text,strlen(text))==(ssize_t)strlen(text)); close(fd);
}
static uint64_t number(const char *path)
{
    unsigned long long v; FILE *f=fopen(path,"r"); CHECK(f);
    CHECK(fscanf(f,"%llu",&v)==1); fclose(f); return v;
}
static void wait_ok(pid_t p)
{
    int s; CHECK(waitpid(p,&s,0)==p); CHECK(WIFEXITED(s)&&WEXITSTATUS(s)==0);
}
static int keyring(const char *name)
{
    FILE *f=fopen("/proc/keys","r"); char line[1024]; unsigned id=0; CHECK(f);
    while(fgets(line,sizeof(line),f)) if(strstr(line,name)) { CHECK(sscanf(line,"%x",&id)==1); break; }
    fclose(f); CHECK(id); return id;
}
static long add_cert(int ring, const char *name)
{
    char path[128]; size_t len; snprintf(path,sizeof(path),"/models/%s.der",name);
    void *data=read_file(path,&len);
    long ret=syscall(SYS_add_key,"asymmetric",NULL,data,len,ring);
    int e=errno; free(data); errno=e; return ret;
}
static int enable(const char *path, int signed_file)
{
    size_t len=0; void *sig=NULL; char name[256];
    if(signed_file) { snprintf(name,sizeof(name),"%s.sig",path); sig=read_file(name,&len); }
    int fd=open(path,O_RDONLY); OK(fd);
    struct fsverity_enable_arg arg={.version=1,.hash_algorithm=1,.block_size=4096,.sig_size=len,.sig_ptr=(uintptr_t)sig};
    int ret=ioctl(fd,FS_IOC_ENABLE_VERITY,&arg), err=errno;
    close(fd); free(sig); errno=err; return ret;
}
static int reg(const char *path)
{
    int f=open(path,O_RDONLY); OK(f);
    struct way_store_register r={.fd=f};
    int ret=ioctl(control,WAY_STORE_REGISTER,&r), e=errno;
    close(f); errno=e; return ret;
}
static struct way_store_info info(int fd)
{
    struct way_store_info i; OK(ioctl(fd,WAY_STORE_INFO,&i)); return i;
}
static int create(uint64_t bytes)
{
    int fd=ioctl(control,WAY_STORE_CREATE,&bytes); OK(fd); return fd;
}
static void setup(void)
{
    int fs=keyring(".fs-verity"), store=keyring(".way-store");
    OK(add_cert(fs,"trusted")); OK(add_cert(fs,"rogue")); OK(add_cert(store,"trusted"));
    ERR(reg("/models/shared.bin"),EPERM);
    DIR *d=opendir("/models"); CHECK(d); struct dirent *e;
    while((e=readdir(d))) {
        size_t n=strlen(e->d_name);
        if(n<5 || (strcmp(e->d_name+n-5,".waym") && strcmp(e->d_name+n-4,".bin"))) continue;
        char path[256]; CHECK(snprintf(path,sizeof(path),"/models/%s",e->d_name)<(int)sizeof(path));
        if(!strcmp(e->d_name,"altered.bin")) ERR(enable(path,1),EKEYREJECTED);
        else OK(enable(path,1));
    }
    closedir(d); OK(enable("/models/unsigned",0));
    OK(ioctl(control,WAY_STORE_SEAL)); OK(ioctl(control,WAY_STORE_SEAL));
    ERR(add_cert(store,"rogue"),EPERM);
    puts("WAY-STORE PASS sealed trust set rejects root additions and altered signature");
}
static void signatures(void)
{
    ERR(reg("/models/unsigned"),EKEYREJECTED);
    ERR(reg("/models/altered.bin"),EKEYREJECTED);
    CHECK(reg("/models/rogue.bin")==-1);
    struct way_store_register r={.fd=-1}; ERR(ioctl(control,WAY_STORE_REGISTER,&r),EBADF);
    r.fd=control; ERR(ioctl(control,WAY_STORE_REGISTER,&r),EBADF);
    r.flags=1; ERR(ioctl(control,WAY_STORE_REGISTER,&r),EINVAL);
    ERR(ioctl(control,WAY_STORE_REGISTER,NULL),EFAULT);
    int fd=reg("/models/shared.bin"); OK(fd);
    struct way_store_info i=info(fd); CHECK(i.bytes==4*MIB&&i.resident==4*MIB);
    ERR(pwrite(fd,"x",1,0),EBADF);
    ERR(mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE,fd,0),EPERM);
    void *p=mmap(NULL,4096,PROT_READ,MAP_SHARED,fd,0); CHECK(p!=MAP_FAILED);
    ERR(mprotect(p,4096,PROT_READ|PROT_WRITE),EACCES);
    ERR(mprotect(p,4096,PROT_EXEC),EACCES);
    CHECK(*(unsigned char *)p==0); munmap(p,4096);
    close(fd);
}
struct accounting { unsigned long rss, pss, shared; };
static struct accounting accounting(pid_t pid, uintptr_t address)
{
    char path[80], line[512]; snprintf(path,sizeof(path),"/proc/%d/smaps",pid);
    FILE *f=fopen(path,"r"); CHECK(f); struct accounting a={0}; int active=0;
    while(fgets(line,sizeof(line),f)) {
        unsigned long start,end,kb; char perms[8];
        if(sscanf(line,"%lx-%lx %7s",&start,&end,perms)==3) active=start==address;
        if(!active) continue;
        if(sscanf(line,"Rss: %lu kB",&kb)==1) a.rss=kb;
        if(sscanf(line,"Pss: %lu kB",&kb)==1) a.pss=kb;
        if(sscanf(line,"Shared_Clean: %lu kB",&kb)==1) a.shared+=kb;
        if(sscanf(line,"Shared_Dirty: %lu kB",&kb)==1) a.shared+=kb;
    }
    fclose(f); return a;
}
static void touch(void *map,size_t bytes)
{
    volatile unsigned char *p=map; unsigned sum=0;
    for(size_t i=0;i<bytes;i+=4096) sum+=p[i];
    CHECK(sum==0);
}
static void shared(void)
{
    int fd=reg("/models/shared.bin"); OK(fd); struct way_store_info i=info(fd);
    int second=reg("/models/shared.bin"); OK(second); CHECK(info(second).id==i.id); close(second);
    void *p=mmap(NULL,i.bytes,PROT_READ,MAP_SHARED,fd,0); CHECK(p!=MAP_FAILED); touch(p,i.bytes);
    pid_t children[3]; uintptr_t addresses[3]; int ready[2], release[2]; OK(pipe(ready)); OK(pipe(release));
    for(int n=0;n<3;n++) {
        children[n]=fork(); OK(children[n]);
        if(!children[n]) {
            close(ready[0]); close(release[1]); munmap(p,i.bytes); close(fd);
            int f=ioctl(control,WAY_STORE_GET,&i.id); OK(f); CHECK(info(f).id==i.id);
            void *map=mmap(NULL,i.bytes,PROT_READ,MAP_SHARED,f,0); CHECK(map!=MAP_FAILED); touch(map,i.bytes);
            uintptr_t a=(uintptr_t)map; CHECK(write(ready[1],&a,sizeof(a))==sizeof(a));
            char c; CHECK(read(release[0],&c,1)==1); munmap(map,i.bytes); close(f); _exit(0);
        }
        /* Read each child's address before forking the next one. */
        CHECK(read(ready[0],&addresses[n],sizeof(addresses[n]))==sizeof(addresses[n]));
    }
    struct accounting a=accounting(getpid(),(uintptr_t)p); unsigned long pss=a.pss, rss=a.rss;
    CHECK(a.shared==4096);
    for(int n=0;n<3;n++) { a=accounting(children[n],addresses[n]); CHECK(a.shared==4096); pss+=a.pss; rss+=a.rss; }
    CHECK(rss==16384 && pss>=4092 && pss<=4096);
    printf("WAY-STORE sharing processes=4 RSS_sum_kB=%lu PSS_sum_kB=%lu resident_bytes=%llu\n",rss,pss,(unsigned long long)i.resident);
    CHECK(write(release[1],"xxx",3)==3); for(int n=0;n<3;n++) wait_ok(children[n]);
    close(ready[0]); close(ready[1]); close(release[0]); close(release[1]);
    close(fd); CHECK(*(unsigned char *)p==0); /* VMA owns final reference. */
    munmap(p,i.bytes); ERR(ioctl(control,WAY_STORE_GET,&i.id),ENOENT);
}
static void rights(void)
{
    int fd=reg("/models/shared.bin"); OK(fd); struct way_store_info i=info(fd);
    int verified=reg("/models/sched-trained.waym"); OK(verified);
    int engine=engine_open(); struct way_engine_load_store load={.fd=verified}; OK(ioctl(engine,WAY_ENGINE_LOAD_STORE,&load)); close(verified);
    pid_t p=fork(); OK(p);
    if(!p) {
        OK(way_drop(WAY_RIGHTS_ALL & ~WAY_RIGHT_MODEL_USE));
        ERR(ioctl(control,WAY_STORE_GET,&i.id),EPERM);
        char c; ERR(pread(fd,&c,1,0),EPERM);
        ERR(mmap(NULL,4096,PROT_READ,MAP_SHARED,fd,0),EPERM);
        ERR(ioctl(fd,WAY_STORE_INFO,&i),EPERM);
        ERR(ioctl(engine,WAY_ENGINE_LOAD_STORE,&load),EPERM);
        struct way_engine_run run={0}; ERR(ioctl(engine,WAY_ENGINE_RUN,&run),EPERM);
        _exit(0);
    }
    wait_ok(p); close(engine); close(fd);
    p=fork(); OK(p);
    if(!p) { OK(way_drop(WAY_RIGHTS_ALL & ~WAY_RIGHT_MODEL_ADMIN)); ERR(reg("/models/shared.bin"),EPERM); _exit(0); }
    wait_ok(p);
}
static void agent_refused(void)
{
    /* This child is minted without MODEL_USE by the test launcher. */
    uint64_t bytes=4096; ERR(ioctl(control,WAY_STORE_CREATE,&bytes),EPERM);
    uint64_t id=1; ERR(ioctl(control,WAY_STORE_GET,&id),EPERM);
}
static void golden(void)
{
    DIR *d=opendir("/models"); CHECK(d); struct dirent *entry; unsigned models=0,cases=0;
    while((entry=readdir(d))) {
        size_t n=strlen(entry->d_name); if(n<5||strcmp(entry->d_name+n-5,".waym")) continue;
        char path[256]; CHECK(snprintf(path,sizeof(path),"/models/%s",entry->d_name)<(int)sizeof(path));
        int store=reg(path); OK(store); int engine=engine_open();
        struct way_engine_load_store load={.fd=store}; OK(ioctl(engine,WAY_ENGINE_LOAD_STORE,&load));
        struct way_store_info si=info(store); close(store);
        ERR(engine_load(engine,"unsigned",8),EPERM);
        strcpy(path+strlen(path)-5,".wayv"); struct vectors v; read_vectors(path,&v);
        for(unsigned c=0;c<v.count;c++) {
            struct vec_case *k=&v.cases[c]; size_t count=(size_t)k->rows*v.out_dim;
            int64_t *out=calloc(count,sizeof(*out)); CHECK(out); struct way_engine_run r;
            OK(engine_run(engine,k->in,k->rows,out,&r));
            CHECK(!memcmp(out,k->out,count*sizeof(*out))&&r.best_index==k->best_index&&r.best_value==k->best_value);
            free(out); free(k->in); free(k->out); cases++;
        }
        free(v.cases); models++;
        /* Engine lifetime holds the store even after every user fd closes. */
        int alive=ioctl(control,WAY_STORE_GET,&si.id); OK(alive); close(alive);
        close(engine); ERR(ioctl(control,WAY_STORE_GET,&si.id),ENOENT);
    }
    closedir(d); CHECK(models>=8&&cases>500);
    printf("WAY-STORE golden models=%u cases=%u mismatches=0\n",models,cases);
    int engine=engine_open(); struct way_engine_load_store load={.fd=control}; ERR(ioctl(engine,WAY_ENGINE_LOAD_STORE,&load),EBADF);
    int kv=create(4096); load.fd=kv; ERR(ioctl(engine,WAY_ENGINE_LOAD_STORE,&load),EINVAL); close(kv); close(engine);
}
static void decision(void)
{
    int s=reg("/models/sched-trained.waym"); OK(s); int engine=engine_open();
    struct way_engine_load_store load={.fd=s}; OK(ioctl(engine,WAY_ENGINE_LOAD_STORE,&load)); close(s);
    int decide=open("/dev/way-decide",O_RDWR); OK(decide);
    struct way_decide_bind bind={.schema=2,.version=1,.engine_fd=engine,.authority=2,.threshold=1};
    OK(ioctl(decide,WAY_DECIDE_IOC_BIND,&bind)); close(engine);
    struct way_decide_call c={.request={.schema=2,.version=1,.count=3,.approved=7,.rule_choice=0}};
    c.request.deadline_ns=now_ns()+1000000000;
    for(unsigned i=0;i<3;i++) c.request.state[i][0]=10*i;
    OK(ioctl(decide,WAY_DECIDE_IOC_CALL,&c)); CHECK(c.result.audit_seq&&c.result.choice==0&&c.result.model_id);
    bind.engine_fd=-1; OK(ioctl(decide,WAY_DECIDE_IOC_BIND,&bind)); close(decide);
}
static void corrupt(void)
{
    int fd=open("/models/corrupt.bin",O_RDONLY); OK(fd);
    struct { struct fiemap m; struct fiemap_extent e; } f={.m={.fm_length=4096,.fm_flags=FIEMAP_FLAG_SYNC,.fm_extent_count=1}};
    OK(ioctl(fd,FS_IOC_FIEMAP,&f)); CHECK(f.m.fm_mapped_extents==1); close(fd);
    int block=open("/dev/loop0",O_RDWR); OK(block); unsigned char byte;
    CHECK(pread(block,&byte,1,f.e.fe_physical)==1); byte^=0xff;
    CHECK(pwrite(block,&byte,1,f.e.fe_physical)==1); OK(fsync(block)); close(block);
    sync(); putfile("/proc/sys/vm/drop_caches","3");
    ERR(reg("/models/corrupt.bin"),EIO);
}
static _Atomic int keep_warm;
static void *warmer(void *arg)
{
    int fd=*(int *)arg;
    while(atomic_load(&keep_warm)) { CHECK(ioctl(fd,WAY_STORE_PIN)==0); OK(ioctl(fd,WAY_STORE_UNPIN)); usleep(10000); }
    return NULL;
}
static void pressure(void)
{
    const char *group="/sys/fs/cgroup/way-store";
    OK(mkdir(group,0755)); putfile("/sys/fs/cgroup/cgroup.subtree_control","+memory");
    putfile("/sys/fs/cgroup/way-store/memory.max","117440512");
    putfile("/sys/fs/cgroup/way-store/memory.swap.max","0");
    int outsider=create(4*MIB); OK(ioctl(outsider,WAY_STORE_UNPIN));
    putfile("/sys/fs/cgroup/way-store/cgroup.procs","0");
    uint64_t before=number("/sys/fs/cgroup/way-store/memory.current");
    int cold=create(16*MIB), next=create(16*MIB), busy=create(16*MIB), warm=create(16*MIB);
    CHECK(pwrite(cold,"cold",4,0)==4); CHECK(pwrite(next,"next",4,0)==4);
    CHECK(pwrite(busy,"busy",4,0)==4); CHECK(pwrite(warm,"warm",4,0)==4);
    OK(ioctl(cold,WAY_STORE_UNPIN)); usleep(100000); OK(ioctl(next,WAY_STORE_UNPIN));
    CHECK(number("/sys/fs/cgroup/way-store/memory.current")-before>=64*MIB);
    sleep(4); OK(ioctl(warm,WAY_STORE_UNPIN));
    atomic_store(&keep_warm,1); pthread_t t; CHECK(!pthread_create(&t,NULL,warmer,&warm));
    size_t bytes=64*MIB; volatile char *anon=mmap(NULL,bytes,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0); CHECK(anon!=MAP_FAILED);
    for(size_t n=0;n<bytes;n+=4096) anon[n]=1;
    atomic_store(&keep_warm,0); CHECK(!pthread_join(t,NULL));
    struct way_store_info a=info(cold), b=info(next), c=info(busy), w=info(warm);
    CHECK(a.state==WAY_STORE_PURGED && b.state==WAY_STORE_PURGED);
    CHECK(a.resident==0 && b.resident==0 && c.state==WAY_STORE_IN_USE && w.state==WAY_STORE_IDLE);
    CHECK(info(outsider).state==WAY_STORE_IDLE);
    char data[4]; CHECK(pread(busy,data,4,0)==4&&!memcmp(data,"busy",4));
    CHECK(ioctl(warm,WAY_STORE_PIN)==0); CHECK(pread(warm,data,4,0)==4&&!memcmp(data,"warm",4));
    ERR(pread(cold,data,4,0),EBUSY); munmap((void *)anon,bytes);
    int audit=wa_open(); OK(audit); struct wa_view view; struct wa_report report;
    OK(wa_load(audit,&view)); wa_check(&view,&report); CHECK(report.chain_ok);
    uint64_t seq_a=0,seq_b=0;
    for(size_t n=0;n<view.count;n++) if(wa_kind(&view.entries[n])==WAY_AUDIT_STORE_PURGE) {
        struct way_store_record r; memcpy(&r,view.entries[n].rec.payload,sizeof(r));
        if(le64toh(r.id)==a.id) seq_a=wa_seq(&view.entries[n]);
        if(le64toh(r.id)==b.id) seq_b=wa_seq(&view.entries[n]);
    }
    CHECK(seq_a&&seq_b&&seq_a<seq_b); wa_free(&view); close(audit);
    /* Refill from a different cgroup must still charge the original owner. */
    putfile("/sys/fs/cgroup/cgroup.procs","0");
    before=number("/sys/fs/cgroup/way-store/memory.current");
    CHECK(ioctl(cold,WAY_STORE_PIN)==1);
    CHECK(number("/sys/fs/cgroup/way-store/memory.current")>=before+15*MIB);
    CHECK(pread(cold,data,4,0)==4&&!memcmp(data,"\0\0\0\0",4));
    CHECK(pwrite(cold,"new!",4,0)==4); OK(ioctl(cold,WAY_STORE_UNPIN));
    CHECK(ioctl(cold,WAY_STORE_PIN)==0); CHECK(pread(cold,data,4,0)==4&&!memcmp(data,"new!",4));
    printf("WAY-STORE pressure purges=2 order=%llu,%llu charged_refill_bytes=%llu\n",
           (unsigned long long)seq_a,(unsigned long long)seq_b,
           (unsigned long long)(number("/sys/fs/cgroup/way-store/memory.current")-before));
    close(cold); close(next); close(busy); close(warm); close(outsider);
    OK(rmdir(group));
}
static void limited_purges(void)
{
    const char *group="/sys/fs/cgroup/way-store-limit";
    OK(mkdir(group,0755));
    putfile("/sys/fs/cgroup/way-store-limit/memory.max","25165824");
    putfile("/sys/fs/cgroup/way-store-limit/memory.swap.max","0");
    putfile("/sys/fs/cgroup/way-store-limit/cgroup.procs","0");
    int buffers[96];
    for(unsigned i=0;i<96;i++) { buffers[i]=create(65536); OK(ioctl(buffers[i],WAY_STORE_UNPIN)); }
    sleep(4);
    int audit=wa_open(); OK(audit); struct way_audit_emit event={0};
    while(ioctl(audit,WAY_IOC_AUDIT_EMIT,&event)==0) {}
    CHECK(errno==EAGAIN);
    struct way_audit_status before,after; OK(wa_status(audit,&before));
    size_t bytes=22*MIB;
    volatile char *anon=mmap(NULL,bytes,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0); CHECK(anon!=MAP_FAILED);
    for(size_t i=0;i<bytes;i+=4096) anon[i]=1;
    unsigned purged=0;
    for(unsigned i=0;i<96;i++) purged+=info(buffers[i]).state==WAY_STORE_PURGED;
    OK(wa_status(audit,&after));
    CHECK(purged>16 && after.dropped>before.dropped);
    /* Throttling cannot block reclaim, and the chain later states its losses. */
    sleep(2); struct wa_view v; struct wa_report r;
    OK(wa_load(audit,&v)); wa_check(&v,&r); CHECK(r.chain_ok&&r.gap_dropped>0);
    printf("WAY-STORE limiter purged=%u dropped_during_pressure=%llu GAP_events=%llu\n",purged,
           (unsigned long long)(after.dropped-before.dropped),(unsigned long long)r.gap_dropped);
    wa_free(&v); close(audit); munmap((void *)anon,bytes);
    for(unsigned i=0;i<96;i++) close(buffers[i]);
    putfile("/sys/fs/cgroup/cgroup.procs","0"); OK(rmdir(group));
}
static void removed_owner(void)
{
    OK(mkdir("/sys/fs/cgroup/way-store-parent",0755));
    putfile("/sys/fs/cgroup/way-store-parent/cgroup.subtree_control","+memory");
    putfile("/sys/fs/cgroup/way-store-parent/memory.max","50331648");
    putfile("/sys/fs/cgroup/way-store-parent/memory.swap.max","0");
    OK(mkdir("/sys/fs/cgroup/way-store-parent/owner",0755));
    OK(mkdir("/sys/fs/cgroup/way-store-parent/peer",0755));
    putfile("/sys/fs/cgroup/way-store-parent/owner/cgroup.procs","0");
    int a=create(8*MIB), b=create(8*MIB);
    OK(ioctl(a,WAY_STORE_UNPIN)); OK(ioctl(b,WAY_STORE_UNPIN));
    putfile("/sys/fs/cgroup/way-store-parent/peer/cgroup.procs","0");
    OK(rmdir("/sys/fs/cgroup/way-store-parent/owner"));
    sleep(4);
    size_t bytes=40*MIB;
    volatile char *anon=mmap(NULL,bytes,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0); CHECK(anon!=MAP_FAILED);
    for(size_t i=0;i<bytes;i+=4096) anon[i]=1;
    CHECK(info(a).state==WAY_STORE_PURGED && info(b).state==WAY_STORE_PURGED);
    munmap((void *)anon,bytes);
    CHECK(ioctl(a,WAY_STORE_PIN)==1); /* Removed owner refills in its ancestor. */
    close(a); close(b);
    putfile("/sys/fs/cgroup/cgroup.procs","0");
    OK(rmdir("/sys/fs/cgroup/way-store-parent/peer"));
    OK(rmdir("/sys/fs/cgroup/way-store-parent"));
}
static void lifecycle(void)
{
    int fd=create(4096); CHECK(ioctl(fd,WAY_STORE_PIN)==0);
    OK(ioctl(fd,WAY_STORE_UNPIN)); CHECK(info(fd).state==WAY_STORE_IN_USE);
    OK(ioctl(fd,WAY_STORE_UNPIN)); CHECK(info(fd).state==WAY_STORE_IDLE);
    ERR(ioctl(fd,WAY_STORE_UNPIN),EINVAL);
    char c; ERR(pread(fd,&c,1,0),EBUSY);
    ERR(pwrite(fd,"x",1,0),EBUSY); ERR(mmap(NULL,4096,PROT_READ,MAP_SHARED,fd,0),EOPNOTSUPP);
    close(fd); uint64_t bytes=0; ERR(ioctl(control,WAY_STORE_CREATE,&bytes),EFBIG);
    bytes=256*MIB+1; ERR(ioctl(control,WAY_STORE_CREATE,&bytes),EFBIG);
}
static void records(void)
{
    int f=wa_open(); OK(f); struct wa_view v; struct wa_report r; OK(wa_load(f,&v)); wa_check(&v,&r); CHECK(r.chain_ok);
    unsigned load=0,refuse=0,release=0,purge=0;
    for(size_t i=0;i<v.count;i++) {
        switch(wa_kind(&v.entries[i])) {
        case WAY_AUDIT_STORE_LOAD: load++; break;
        case WAY_AUDIT_STORE_REFUSE: refuse++; break;
        case WAY_AUDIT_STORE_RELEASE: release++; break;
        case WAY_AUDIT_STORE_PURGE: purge++; break;
        }
    }
    CHECK(load&&refuse&&release&&purge);
    printf("WAY-STORE audit hash_chain=valid load=%u refuse=%u release=%u purge=%u\n",load,refuse,release,purge);
    wa_free(&v); close(f);
}
/* A case's agent acts for @user (its real uid; the effective uid stays 0).
 * The agents of one user share one audit pool, so a case that needs a full
 * burst of records takes a user of its own. */
static void run_as(const char *name, void (*fn)(void), uint64_t rights_mask, uid_t user)
{
    test_name=name; pid_t p=fork(); OK(p);
    if(!p) {
        if(user) OK(setresuid(user,0,0));
        OK(way_mint_agent(rights_mask)); fn(); printf("WAY-STORE PASS %s\n",name); fflush(stdout); _exit(0);
    }
    wait_ok(p);
}
static void run(const char *name, void (*fn)(void), uint64_t rights_mask)
{
    run_as(name,fn,rights_mask,0);
}
int main(void)
{
    setbuf(stdout,NULL); control=open("/dev/way-store",O_RDWR); OK(control); setup();
    run("signature and immutable mappings",signatures,WAY_RIGHTS_ALL);
    run("shared physical pages and lifetime",shared,WAY_RIGHTS_ALL);
    run("current rights on inherited descriptors",rights,WAY_RIGHTS_ALL);
    run("agent without MODEL_USE",agent_refused,WAY_RIGHTS_ALL&~WAY_RIGHT_MODEL_USE);
    run("store engine golden vectors",golden,WAY_RIGHTS_ALL);
    run("decision binding uses verified model",decision,WAY_RIGHTS_ALL);
    run("altered disk block refused",corrupt,WAY_RIGHTS_ALL);
    run("pin state machine",lifecycle,WAY_RIGHTS_ALL);
    run("memcg pressure and ordered purge",pressure,WAY_RIGHTS_ALL);
    run_as("purge audit limiter and GAP",limited_purges,WAY_RIGHTS_ALL,4701);
    run("removed owner reclaims in ancestor",removed_owner,WAY_RIGHTS_ALL);
    records(); close(control); puts("WAY-STORE PASS all cases"); return 0;
}
