/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include "system_cli_abi.h"

__attribute__((noreturn)) void cli_hostname(int argc,const char **argv){
    const int mib[]={1,10}; // CTL_KERN, KERN_HOSTNAME
    if(argc==2&&argv[1][0]!='-'){
        struct Answer r=cli_trap(202,PTR(mib),2,0,0,PTR(argv[1]),cli_len(argv[1]));
        if(cli_ok(r,0))cli_exit(0);
        if(r.carry&&r.n==1)cli_error("hostname: permission denied\n");
        else cli_error("hostname: could not set host name\n");
        cli_exit(1);
    }
    int brief=argc==2&&cli_eq(argv[1],"-s");
    if(argc!=1&&!brief){cli_error("usage: hostname [-s | NAME]\n");cli_exit(1);}
    char text[256];Word n=sizeof(text);
    struct Answer r=cli_trap(202,PTR(mib),2,PTR(text),PTR(&n),0,0);
    if(!cli_ok(r,0)||n<2||n>sizeof(text)||text[n-1]!=0){
        cli_error("hostname: could not read kernel host name\n");cli_exit(1);
    }
    Word count=0;
    while(count<n-1&&text[count]&&(!brief||text[count]!='.'))count++;
    text[count++]='\n';
    cli_exit(cli_output(1,text,count)?0:1);
}
