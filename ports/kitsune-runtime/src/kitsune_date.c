/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include "system_cli_abi.h"
struct Timeval { long seconds; int micros; int padding; };
struct Civil { unsigned y,m,d,h,minute,sec; Word epoch; };
enum { CAP=512 };
static int leap(unsigned y){return y%4==0&&(y%100!=0||y%400==0);}
static void fill(struct Civil *c,Word t) {
    static const Byte month[]={31,28,31,30,31,30,31,31,30,31,30,31};
    c->epoch=t;
    Word days=t/86400;
    unsigned tod=(unsigned)(t%86400);
    c->h=tod/3600;c->minute=tod/60%60;c->sec=tod%60;
    c->y=1970;
    while(days>=(Word)(365+leap(c->y))){days-=365+leap(c->y);c->y++;}
    c->m=1;
    while(c->m<12){
        unsigned size=month[c->m-1]+(c->m==2&&leap(c->y));
        if(days<size)break;
        days-=size;c->m++;
    }
    c->d=(unsigned)days+1;
}
static int put(char *out,Word *at,char c){if(*at>=CAP-1)return 0;out[(*at)++]=c;return 1;}
static int text(char*out,Word*at,const char*s){while(*s)if(!put(out,at,*s++))return 0;return 1;}
static int digits(char *out,Word *at,Word n,unsigned width){
    char stack[20];unsigned count=0;
    do{stack[count++]=(char)('0'+n%10);n/=10;}while(n);
    while(count<width)stack[count++]='0';
    while(count)if(!put(out,at,stack[--count]))return 0;
    return 1;
}
static int render(char*out,Word*at,const char*f,const struct Civil*c){
    while(*f){
        if(*f!='%'){if(!put(out,at,*f++))return 0;continue;}
        switch(*++f){
        case '%': if(!put(out,at,'%'))return 0;break;
        case 'Y': if(!digits(out,at,c->y,4))return 0;break;
        case 'm': if(!digits(out,at,c->m,2))return 0;break;
        case 'd': if(!digits(out,at,c->d,2))return 0;break;
        case 'H': if(!digits(out,at,c->h,2))return 0;break;
        case 'M': if(!digits(out,at,c->minute,2))return 0;break;
        case 'S': if(!digits(out,at,c->sec,2))return 0;break;
        case 'F': if(!render(out,at,"%Y-%m-%d",c))return 0;break;
        case 'T': if(!render(out,at,"%H:%M:%S",c))return 0;break;
        case 'Z': if(!text(out,at,"UTC"))return 0;break;
        case 'z': if(!text(out,at,"+0000"))return 0;break;
        case 's': if(!digits(out,at,c->epoch,1))return 0;break;
        default:return 0;
        }
        f++;
    }
    return 1;
}
__attribute__((noreturn)) void cli_date(int argc,const char **argv){
    const char *fmt="%F %T %Z";int format=0;
    for(int i=1;i<argc;i++){
        if(cli_eq(argv[i],"-u"))continue;
        if(argv[i][0]=='+'&&!format){fmt=argv[i]+1;format=1;continue;}
        cli_error("usage: date [-u] [+FORMAT]\n");cli_exit(1);
    }
    struct Timeval tv;
    if(!cli_ok(cli_trap(116,PTR(&tv),0,0,0,0,0),0)||
        tv.seconds<0||(Word)tv.seconds>0xffffffffUL||tv.micros<0||tv.micros>=1000000){
        cli_error("date: real-time clock unavailable\n");cli_exit(1);
    }
    struct Civil c;fill(&c,(Word)tv.seconds);
    char out[CAP];Word at=0;
    if(!render(out,&at,fmt,&c)||!put(out,&at,'\n')){
        cli_error("date: unsupported or oversized format\n");cli_exit(1);
    }
    cli_exit(cli_output(1,out,at)?0:1);
}
