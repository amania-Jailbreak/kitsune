/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include "../../ports/kitsune-runtime/src/system_cli_abi.h"

#ifdef SYSTEM_CLI_UNPRIV
__attribute__((noreturn)) void probe(void){
    if(!cli_ok(cli_trap(23,501,0,0,0,0,0),0)||
        !cli_ok(cli_trap(25,0,0,0,0,0,0),501))cli_exit(90);
    const char *path="/bin/hostname",*const argv[]={path,"bad-side-effect.test",0},*const env[]={0};
    cli_trap(59,PTR(path),PTR(argv),PTR(env),0,0,0);
    cli_exit(91);
}
#else
static void line(const char *p){(void)cli_output(1,p,cli_len(p));}
static void need(int x,unsigned step){if(!x){line("[system-cli] fixture FAIL\n");cli_exit(step);}}
static unsigned child(const char *path,const char *x,const char*y){
    const char *const av[]={path,x,y,0},*const env[]={0};
    unsigned pid=0,status=0;
    need(cli_ok(cli_trap(244,PTR(&pid),PTR(path),0,PTR(av),PTR(env),0),0)&&pid>1,30);
    need(cli_ok(cli_trap(400,pid,PTR(&status),0,0,0,0),pid)&&(status&255)==0,31);
    return status>>8;
}
static int current(const char *want){
    char text[256];Word n=sizeof(text);
    static const char key[]="kern.hostname";
    return cli_ok(cli_trap(274,PTR(key),sizeof(key)-1,PTR(text),PTR(&n),0,0),0)&&
           n==cli_len(want)+1&&cli_eq(text,want);
}
static Word counter(void){return cli_trap((Word)-3,0,0,0,0,0,0).n;}
static unsigned freq(void){Word f;__asm__ volatile("mrs %0,cntfrq_el0":"=r"(f));return f;}
static void number(Word value){
    char text[22];unsigned i=sizeof(text);text[--i]='\n';
    do{text[--i]=(char)('0'+value%10);value/=10;}while(value);
    (void)cli_output(1,text+i,sizeof(text)-i);
}
__attribute__((noreturn)) void probe(void){
    const char *host="/bin/hostname",*date="/bin/date",*sleep="/bin/sleep";
    unsigned frequency=freq();
    need(frequency>0,32);
    line("[system-cli] hostname default\n");
    need(current("kitsune")&&child(host,0,0)==0,33);
    need(child(host,"vm-proof.test",0)==0&&current("vm-proof.test"),34);
    line("[system-cli] hostname changed\n");
    need(child(host,0,0)==0&&child(host,"-s",0)==0,35);
    need(child("/usr/libexec/hostname-drop",0,0)==1&&current("vm-proof.test"),36);
    need(child(host,"invalid..test",0)==1&&current("vm-proof.test"),37);
    line("[system-cli] hostname state and UID authorization PASS\n");
    line("[system-cli] first date sample\n");
    need(child(date,"-u","+%s")==0,38);
    need(child(date,"-u","+%FT%TZ")==0,39);
    need(child(date,"-u","+%Q")==1,40);
    need(child(sleep,"-1",0)==1,41);
    need(child(sleep,"0",0)==0,42);
    Word start=counter();
    need(child(sleep,"1.10",0)==0,43);
    Word elapsed=counter()-start;
    need(elapsed>=(Word)frequency*11/10 && elapsed<(Word)frequency*30,44);
    line("[system-cli] elapsed hardware ticks at frequency\n");number(elapsed);number(frequency);
    line("[system-cli] second date sample\n");
    need(child(date,"-u","+%s")==0,45);
    line("[system-cli] real date and deadline PASS\n");

    unsigned char cfg[]={1,1,24,0,192,0,2,2};
    static const char node[]="kitsune.net.en0";
    need(cli_ok(cli_trap(274,PTR(node),sizeof(node)-1,0,0,PTR(cfg),sizeof(cfg)),0),46);
    need(child("/usr/bin/host","kit.test",0)==64,47);
    unsigned result=child("/usr/bin/host","kit.test","192.0.2.1");
    need(result==0||result==3,48);
    line("[system-cli] host completed\n");cli_exit(result);
}
#endif
