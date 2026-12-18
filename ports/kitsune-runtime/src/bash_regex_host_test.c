// SPDX-License-Identifier: MIT OR Apache-2.0
#include <assert.h>
#include <stddef.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct { int magic; size_t nsub; const char *end; void *program; } R;
typedef struct { long long begin,end; } M;
extern int kitsune_regcomp(R *,const char *,int);
extern int kitsune_regexec(const R *,const char *,size_t,M *,int);
extern size_t kitsune_regerror(int,const R *,char *,size_t);
extern void kitsune_regfree(R *);

static void check(const char *expr,const char *s,int flags,int starts,int stops) {
    R r;
    M hit[4];
    assert(!kitsune_regcomp(&r,expr,flags));
    assert(kitsune_regexec(&r,s,4,hit,0)==(starts<0));
    if (starts>=0 && (hit[0].begin!=starts||hit[0].end!=stops)) fprintf(stderr, "%s matches %lld..%lld not %d..%d\n",expr,hit[0].begin,hit[0].end,starts,stops);
    if (starts>=0) assert(hit[0].begin==starts&&hit[0].end==stops);
    kitsune_regfree(&r);
}
static void compare(const char *expr, char *s) {
    regex_t host;
    R kitsune;
    assert(!regcomp(&host,expr,REG_EXTENDED));
    assert(!kitsune_regcomp(&kitsune,expr,1));
    assert(host.re_nsub==kitsune.nsub);
    regmatch_t a[4]; M b[4];
    int ar=regexec(&host,s,4,a,0),br=kitsune_regexec(&kitsune,s,4,b,0);
    assert(ar==br);
    if (!ar) for (int i=0;i<4;++i)
        assert(a[i].rm_so==b[i].begin && a[i].rm_eo==b[i].end);
    regfree(&host); kitsune_regfree(&kitsune);
}
int main(void) {
    check("^[0-9.]+$","27.2",1,0,4);
    check("^[0-9.]+$","not-a-version",1,-1,0);
    check("^[0-9.]+$","",1,-1,0);
    check("^[0-9]+$","0012",1,0,4);
    check("^([0-9a-f]{40}|[0-9a-f]{64})$","013bf00d550d9645bbbb3bc62071157d5069ec9f",1,0,40);
    check("^([0-9a-f]{40}|[0-9a-f]{64})$","0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",1,0,64);
    check("^(HOMEBREW_|SUDO_ASKPASS=|(all|no|ftp|https?)_proxy=)","https_proxy=https://example.invalid",1,0,12);
    check("^(HOMEBREW_|SUDO_ASKPASS=|(all|no|ftp|https?)_proxy=)","no_prox=ignored",1,-1,0);
    check("^(HOMEBREW_PREFIX|HOMEBREW_LIBRARY)(=|$)","HOMEBREW_PREFIX=/",1,0,16);
    check("\\b[a-z][a-z]_[A-Z][A-Z]\\.(utf8|UTF-8)\\b","de_DE.UTF-8\n",1,0,11);
    check("a|ab","xab",1,1,3); // Leftmost first, longest at that start.
    check("([A-Z]+)-([[:digit:]]{2,4})","xQq-12345",3,0,8);
    check("[^x]*$","xA\nZ",9,1,2);
    check("abc.*","Xabc\nlast",9,1,4);
    check("a{2,}","xyzbaaaaa",1,4,9);
    check("(a?)*","aaa",1,0,3);
    check("a*","",1,0,0);
    check("[a-z]+","CCC",3,0,3);
    check("x*","",16,-1,0);
    check("x*","x*",16,0,2);
    check("[^-]","-",1,-1,0);
    check("[]-]","-",1,0,1);
    check("^[[:blank:][:alpha:]]+$","X\t Q",1,0,4);
    R r; M m[5];
    assert(!kitsune_regcomp(&r,"(ab)(cd)?",1));
    assert(r.nsub==2 && !kitsune_regexec(&r,"zx ab",5,m,0));
    assert(m[0].begin==3 && m[0].end==5 && m[1].begin==3 && m[1].end==5);
    assert(m[2].begin==-1 && m[2].end==-1 && m[4].begin==-1 && m[4].end==-1);
    kitsune_regfree(&r);
    assert(!kitsune_regcomp(&r,"^a.b$",1));
    const char binary[]={'z','a',0,'b','z'};
    m[0]=(M){1,4};
    assert(!kitsune_regexec(&r,binary,1,m,4) && m[0].begin==1 && m[0].end==4);
    m[0]=(M){1,4}; assert(kitsune_regexec(&r,binary,1,m,4|1)==1);
    kitsune_regfree(&r);
    assert(!kitsune_regcomp(&r,"(ab)",1|4));
    m[0]=(M){81,82}; assert(!kitsune_regexec(&r,"ab",1,m,0) && m[0].begin==81);
    kitsune_regfree(&r);
    assert(kitsune_regcomp(&r,"[z-a]",1)==11);
    assert(kitsune_regcomp(&r,"[[:unknown:]]",1)==4);
    assert(kitsune_regcomp(&r,"(test",1)==8);
    assert(kitsune_regcomp(&r,"a{3,1}",1)==10);
    assert(kitsune_regcomp(&r,"a{1",1)==9);
    assert(kitsune_regcomp(&r,"a**",1)==13);
    assert(kitsune_regcomp(&r,"a\\",1)==5);
    assert(kitsune_regcomp(&r,"(a)\\1",1)==-1);
    assert(kitsune_regcomp(&r,"a",0)==-1);
    char error[8]; assert(kitsune_regerror(9,&r,0,0)>sizeof(error));
    assert(kitsune_regerror(9,&r,error,sizeof error)>sizeof(error) && !error[7]);
    const char *expr[]={"x*", "ab|ba", "^a+$", "a{2,3}", "(ab)(ab)?", "([^a]+)a",
                        "a(b|a)b", "([ab]+)(c)?", "(ab){2}", "[[:alpha:]]+$", "(a*)(b*)", "a?b"};
    char input[6]={0};
    for (unsigned i=0;i<243;++i) {
        unsigned j=i;
        for (unsigned k=0;k<5;++k) { input[k]=(char)('a'+j%3); j/=3; }
        for (unsigned k=0;k<sizeof(expr)/sizeof(expr[0]);++k) compare(expr[k],input);
    }
    assert(!kitsune_regcomp(&r,"(a|aa)*b",1));
    char hard[150]; memset(hard,'a',sizeof hard-1); hard[sizeof hard-1]=0;
    assert(kitsune_regexec(&r,hard,4,m,0)==12);
    kitsune_regfree(&r);
    puts("Kitsune bounded ERE: Brew cases, captures, flags, errors, budgets, 2916 comparisons PASS");
}
