/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long u64;
struct result {u64 out, second; unsigned err;};
static struct result c(u64 n,u64 a,u64 b,u64 d,u64 e,u64 f){
 register u64 x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=d,x3 __asm__("x3")=e,x4 __asm__("x4")=f,x16 __asm__("x16")=n;
 unsigned err;
 __asm__ volatile("svc #0x80\n\tcset %w[err],cs":"+r"(x0),"+r"(x1),[err]"=&r"(err):"r"(x2),"r"(x3),"r"(x4),"r"(x16):"cc","memory");
 return (struct result){x0,x1,err};
}
static struct result one(u64 n,u64 a){return c(n,a,0,0,0,0);}
static int ok(struct result r,u64 n){return !r.err&&r.out==n;}
static int denied(struct result r,u64 n){return r.err&&r.out==n;}
static const char path[]="/etc/kitsune/root-only";
static const char group_file[]="/etc/kitsune/group-read";
static const char other_file[]="/etc/kitsune/other-read";
static const char all_file[]="/etc/kitsune/all-read";
static const char owner_exec[]="/bin/owner-exec";
static const char no_exec[]="/bin/no-exec";
static const char self[]="/bin/cred";
static _Noreturn void done(unsigned status){one(1,status);__builtin_trap();}
#define CHECK(x,n) do{if(!(x))done(n);}while(0)
static void text(const char*s){u64 n=0;while(s[n])++n;c(4,1,(u64)s,n,0,0);}
static int read_open(const char *path){
 struct result fd=one(5,(u64)path);
 return !fd.err && ok(one(6,fd.out),0);
}
static int stat_mode(const char *path, unsigned short mode){
 // LP64 Darwin stat64: 32-bit dev, 16-bit mode, 16-bit link count.
 unsigned long storage[20];
 return ok(c(338,(u64)path,(u64)storage,0,0,0),0)
     && ((storage[0]>>32)&65535)==(0100000|mode);
}
static struct result try_exec(const char *path){
 char *args[]={(char*)path,"unexpected",0}; char *env[]={0};
 return c(59,(u64)path,(u64)args,(u64)env,0,0);
}
static void restricted(void) {
 CHECK(ok(one(24,0),501)&&ok(one(25,0),501)&&ok(one(47,0),20)&&ok(one(43,0),20),41);
 CHECK(denied(one(23,0),1)&&denied(one(183,0),1)&&denied(one(181,0),1)&&denied(one(182,0),1),42);
 CHECK(denied(one(5,(u64)path),13)&&denied(c(33,(u64)path,4,0,0,0),13),43);
 CHECK(denied(one(5,(u64)group_file),13)&&read_open(other_file)&&read_open(all_file),44);
 CHECK(denied(c(33,(u64)owner_exec,1,0,0,0),13),45);
}
_Noreturn void probe(u64 argc,const char **argv) {
 if(argc>1){(void)argv;restricted();text("kitsune credentials: exec preserves dropped identity PASS\n");done(0);}
 CHECK(ok(one(20,0),101)&&ok(one(24,0),0),11);
 CHECK(read_open(path)&&read_open(group_file)&&read_open(other_file),12);
 CHECK(stat_mode(path,0400)&&stat_mode(group_file,0440)&&stat_mode(other_file,0404)
       &&stat_mode(all_file,0444)&&stat_mode(owner_exec,0700)&&stat_mode(no_exec,0644),19);
 CHECK(ok(one(183,501),0)&&ok(one(24,0),0)&&ok(one(25,0),501),13);
 CHECK(denied(one(5,(u64)path),13)&&ok(c(33,(u64)path,4,0,0,0),0),14);
 CHECK(read_open(group_file)&&denied(one(5,(u64)other_file),13)&&read_open(all_file),20);
 CHECK(ok(one(183,0),0)&&ok(one(181,20),0)&&ok(one(23,501),0),15);
 restricted();
 struct result k=one(2,0);
 CHECK(!k.err,16);
 if(k.second){restricted();char *args[]={(char*)self,"after-exec",0};char *env[]={0};
    CHECK(denied(try_exec(owner_exec),13)&&denied(try_exec(no_exec),13),21);
    c(59,(u64)self,(u64)args,(u64)env,0,0);done(17);}
 unsigned wait=99;
 CHECK(ok(c(7,k.out,(u64)&wait,0,0,0),k.out)&&!wait,18);
 restricted();
 text("kitsune credentials: root control, real/effective access, drop and fork PASS\n");
 done(0);
}
