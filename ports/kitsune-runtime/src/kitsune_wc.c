/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original POSIX C-locale line, word and byte counter for Kitsune. */
typedef unsigned long word;
struct reply {word value;unsigned error;};
static struct reply syscall3(word nr,word a,word b,word c){
 register word x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c,x16 __asm__("x16")=nr;
 unsigned carry;
 __asm__ volatile("svc #0x80\n\tcset %w[e],cs":"+r"(x0),[e]"=&r"(carry):"r"(x1),"r"(x2),"r"(x16):"cc","memory");
 return (struct reply){x0,carry};
}
static int out(unsigned fd,const char *s,word n){
 while(n){
  struct reply r=syscall3(4,fd,(word)s,n);
  if(r.error&&r.value==4)continue;
  if(r.error||!r.value||r.value>n)return 0;
  s+=r.value;n-=r.value;
 }
 return 1;
}
static int text(unsigned fd,const char*s){
 word n=0;while(s[n])++n;return out(fd,s,n);
}
struct counts {word lines,words,bytes;};
static int stream(word fd,struct counts *t){
 unsigned char buf[2048];
 int inside=0;
 for(;;){
  struct reply r=syscall3(3,fd,(word)buf,sizeof(buf));
  if(r.error&&r.value==4)continue;
  if(r.error||r.value>sizeof(buf))return 0;
  if(!r.value)return 1;
  t->bytes+=r.value;
  for(word i=0;i<r.value;++i){
   unsigned x=buf[i];
   const int space=x==' '||(x>='\t'&&x<='\r');
   t->lines+=(x=='\n');
   t->words+=!space&&!inside;
   inside=!space;
  }
 }
}
static int decimal(word n){
 char s[20];unsigned p=sizeof(s);
 do {s[--p]=(char)('0'+n%10);n/=10;}while(n);
 return out(1,s+p,sizeof(s)-p);
}
static int print_counts(struct counts t,unsigned flags,const char *name){
 const word all[]={t.lines,t.words,t.bytes};
 int first=1;
 for(unsigned i=0;i<3;++i){
  if(!(flags&(1u<<i)))continue;
  if((!first&&!out(1," ",1))||!decimal(all[i]))return 0;
  first=0;
 }
 return (!name||(out(1," ",1)&&text(1,name)))&&out(1,"\n",1);
}
static int dash(const char *s){return s[0]=='-'&&!s[1];}
static void report(const char *s){
 (void)(text(2,"wc: ")&&text(2,s)&&text(2,": input error\n"));
}
__attribute__((noreturn)) void kitsune_wc(word argc,const char **argv){
 word i=1;unsigned flags=0,status=0;
 while(i<argc&&argv[i][0]=='-'&&argv[i][1]){
  const char *a=argv[i++];
  if(a[1]=='-'&&!a[2])break;
  for(word j=1;a[j];++j){
   if(a[j]=='l')flags|=1;
   else if(a[j]=='w')flags|=2;
   else if(a[j]=='c')flags|=4;
   else {text(2,"usage: wc [-lwc] [file ...]\n");status=1;goto done;}
  }
 }
 if(!flags)flags=7;
 if(i==argc){
  struct counts t={0,0,0};
  if(!stream(0,&t)){report("standard input");status=1;}
  else if(!print_counts(t,flags,0))status=1;
 }else{
  struct counts total={0,0,0};word n=argc-i;
  for(;i<argc;++i){
   const char *f=argv[i];const int stdin_arg=dash(f);
   struct reply fd=stdin_arg?(struct reply){0,0}:syscall3(5,(word)f,0,0);
   if(fd.error){report(f);status=1;continue;}
   struct counts t={0,0,0};
   const int ok=stream(fd.value,&t);
   const int closed=stdin_arg||!syscall3(6,fd.value,0,0).error;
   if(!ok||!closed){report(f);status=1;continue;}
   if(!print_counts(t,flags,f))status=1;
   total.lines+=t.lines;total.words+=t.words;total.bytes+=t.bytes;
  }
  if(n>1&&!print_counts(total,flags,"total"))status=1;
 }
done:
 syscall3(1,status,0,0);
 for(;;){}
}
