/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long Word;
typedef unsigned char Byte;
struct Answer { Word n; unsigned carry; };
static inline struct Answer cli_trap(Word nr,Word a,Word b,Word c,Word d,Word e,Word f){
    register Word x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,
        x3 __asm__("x3")=d,x4 __asm__("x4")=e,x5 __asm__("x5")=f,x16 __asm__("x16")=nr;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[k],cs":"+r"(x0),[k]"=&r"(carry):
          "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x16):"cc","memory");
    return (struct Answer){x0,carry};
}
#define PTR(p) ((Word)(p))
static inline Word cli_len(const char*s){Word i=0;while(s[i])i++;return i;}
static inline int cli_eq(const char*a,const char*b){
    while(*a&&*a==*b){a++;b++;}return *a==*b;
}
static inline int cli_ok(struct Answer a,Word v){return !a.carry&&a.n==v;}
static inline int cli_output(int fd,const char*s,Word n){
    while(n){
        struct Answer r=cli_trap(4,fd,PTR(s),n,0,0,0);
        if(r.carry&&r.n==4)continue;
        if(r.carry||r.n==0||r.n>n)return 0;
        n-=r.n;s+=r.n;
    }
    return 1;
}
static inline void cli_error(const char*s){(void)cli_output(2,s,cli_len(s));}
__attribute__((noreturn)) static inline void cli_exit(unsigned x){
    cli_trap(1,x,0,0,0,0,0);for(;;){}
}
