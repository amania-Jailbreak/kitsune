/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include "system_cli_abi.h"
enum { DAY=86400, BILLION=1000000000 };
static int interval(const char *p,Word *out){
    Word seconds=0,nanoseconds=0;
    unsigned frac=0,digits=0;
    while(*p>='0'&&*p<='9'){
        unsigned d=(unsigned)(*p++-'0');
        if(seconds>(DAY-d)/10)return 0;
        seconds=seconds*10+d;digits++;
    }
    if(*p=='.'){
        p++;
        while(*p>='0'&&*p<='9'){
            if(frac==9)return 0;
            nanoseconds=nanoseconds*10+(unsigned)(*p++-'0');frac++;
        }
    }
    if(*p||(!digits&&!frac)||(seconds==DAY&&nanoseconds))return 0;
    for(;frac<9;frac++)nanoseconds*=10;
    *out=seconds*BILLION+nanoseconds;
    return 1;
}
static struct Answer mach(long n,Word a){return cli_trap((Word)n,a,0,0,0,0,0);}
__attribute__((noreturn)) void cli_sleep(int argc,const char **argv){
    Word ns;
    if(argc!=2||!interval(argv[1],&ns)){
        cli_error("usage: sleep SECONDS[.FRACTION]\n");cli_exit(1);
    }
    if(ns==0)cli_exit(0);
    unsigned timebase[2]={0,0};
    if(mach(-89,PTR(timebase)).n!=0||!timebase[0]||!timebase[1]){
        cli_error("sleep: hardware timebase unavailable\n");cli_exit(1);
    }
    Word n=timebase[0],d=timebase[1],whole=ns/n;
    if(whole>(~0UL)/d){cli_error("sleep: deadline overflow\n");cli_exit(1);}
    Word ticks=whole*d;
    Word tail=((ns%n)*d+n-1)/n;
    Word now=mach(-3,0).n;
    if(tail>~0UL-ticks||ticks+tail>~0UL-now){
        cli_error("sleep: deadline overflow\n");cli_exit(1);
    }
    Word deadline=now+ticks+tail;
    // Mach returns its result in x0, not the BSD carry convention.
    if(mach(-90,deadline).n!=0||mach(-3,0).n<deadline){
        cli_error("sleep: timer wait did not reach its deadline\n");cli_exit(1);
    }
    cli_exit(0);
}
