/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include "zsh_dirent.h"
typedef unsigned long W;
extern int open(const char *,int,...), close(int), fcntl(int,int,...);
extern int *__error(void);
extern long write(int,const void *,W);
extern void _exit(int);
/* Real eager imports avoid requiring a linker-only lazy binder symbol. */
static DIR *(*volatile open_dir)(const char *)=opendir;
static struct dirent *(*volatile next_entry)(DIR *)=readdir;
static int (*volatile close_dir)(DIR *)=closedir;
static void (*volatile rewind_dir)(DIR *)=rewinddir;
static int (*volatile open_fd)(const char *,int,...)=open;
static int (*volatile close_fd)(int)=close;
static int (*volatile fd_control)(int,int,...)=fcntl;
static int *(*volatile get_errno)(void)=__error;
static long (*volatile emit)(int,const void *,W)=write;
static void (*volatile leave)(int)=_exit;
#define opendir open_dir
#define readdir next_entry
#define closedir close_dir
#define rewinddir rewind_dir
#define open open_fd
#define close close_fd
#define fcntl fd_control
#define __error get_errno
#define write emit
#define _exit leave
#define CHECK(p,n) do{if(!(p)){_exit(n);for(;;){}}}while(0)
static int same(const char *a,const char *b) {while(*a&&*a==*b){++a;++b;}return *a==*b;}
static W one_pass(DIR *d){
 unsigned seen=0, dot=0,dotdot=0,long_name=0;
 W digest=9;
 struct dirent *e;
 *__error()=71;
 while((e=readdir(d))!=0){
   CHECK(e->d_ino && e->d_reclen>=24 && !(e->d_reclen&7)
         && e->d_namlen && e->d_name[e->d_namlen]==0,31);
   if(same(e->d_name,".")){++dot;CHECK(e->d_type==4,32);}
   else if(same(e->d_name,"..")){++dotdot;CHECK(e->d_type==4,33);}
   else {
     CHECK(e->d_type==8,34);
     if(e->d_namlen==255){for(unsigned i=0;i<255;++i)CHECK(e->d_name[i]=='z',35);++long_name;}
   }
   for(unsigned i=0;i<e->d_namlen;++i)digest=digest*131+(unsigned char)e->d_name[i];
   ++seen;
 }
 CHECK(seen==53&&dot==1&&dotdot==1&&long_name==1&&*__error()==71,36);
 CHECK(!readdir(d)&&*__error()==71,37);
 return digest;
}
int main(void){
 CHECK(!opendir("/usr/bin/dir-stream-probe")&&*__error()==20,21);
 CHECK(!opendir("/no-entry-for-dir-stream-probe")&&*__error()==2,22);
 int fd=open("/",0);CHECK(fd>=3&&!close(fd),23);
 DIR *d=opendir("/libc-dir-fixture");
 CHECK(d&&fcntl(fd,1)==1,24);
 DIR *independent=opendir("/libc-dir-fixture");
 CHECK(independent,25);
 struct dirent *first=readdir(d),*other=readdir(independent);
 CHECK(first&&other&&first!=other&&same(first->d_name,".")&&same(other->d_name,"."),26);
 CHECK(readdir(d)&&same(first->d_name,"..")&&same(other->d_name,"."),27);
 rewinddir(d);rewinddir(independent);
 W a=one_pass(d), b=one_pass(independent);CHECK(a==b,28);
 rewinddir(d);CHECK(one_pass(d)==a,29);
 CHECK(!closedir(independent)&&!closedir(d)&&fcntl(fd,1)==-1&&*__error()==9,30);
 static const char pass[]="[dir-stream] PASS LP64 layout, batching, independent cursors, EOF, rewind, close-on-exec and failures\n";
 write(1,pass,sizeof(pass)-1);
 _exit(0);
 for(;;){}
}
