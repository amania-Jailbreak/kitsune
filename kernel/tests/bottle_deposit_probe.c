// SPDX-License-Identifier: MIT OR Apache-2.0
/* Original, purpose-built USTAR acceptance harness, not tar/brew. */
typedef unsigned long U;
static inline long call(long nr,U a,U b,U c){
  register U x0 __asm("x0")=a,x1 __asm("x1")=b,x2 __asm("x2")=c,x16 __asm("x16")=nr;
  __asm volatile("svc #0x80\n\tcneg x0,x0,cs":"+r"(x0):"r"(x1),"r"(x2),"r"(x16):"cc","memory");
  return (long)x0;
}
#define P(x) ((U)(x))
static char hdr[512], path[272];
static unsigned char bytes[81920], back[4096], statbuf[144];
static U strlen0(const char *s){U n=0;while(s[n])++n;return n;}
static void out(const char*s){call(4,1,P(s),strlen0(s));}
static int equal(const void *a,const void *b,U n){
  const unsigned char *x=a,*y=b;for(U i=0;i<n;i++)if(x[i]!=y[i])return 0;return 1;
}
static long oct(const char *s,U n){
  U k=0;while(k<n && s[k]==' ')++k;
  long v=0; U digits=0;
  for(;k<n&&s[k]>='0'&&s[k]<='7';++k){v=8*v+(s[k]-'0');digits++;}
  for(;k<n;++k)if(s[k]&&s[k]!=' ')return -1;
  return digits?v:-1;
}
static int full(int fd,void *p,U n){
  U k=0;while(k<n){long r=call(3,fd,P(p)+k,n-k);if(r<=0||r>(long)(n-k))return 0;k+=r;}return 1;
}
static int write_full(int fd,const void *p,U n){
  U k=0;while(k<n){long r=call(4,fd,P(p)+k,n-k);if(r<=0||r>(long)(n-k))return 0;k+=r;}return 1;
}
static int name(void){
  const char anchor[]="/Cellar/";
  for(U i=0;i<sizeof(anchor)-1;i++)path[i]=anchor[i];
  U at=sizeof(anchor)-1;
  U n=0;
  while(n<100 && hdr[n])n++;
  if(!n || n>=100 || hdr[0]=='/' || hdr[345])return 0;
  if(hdr[n-1]=='/')n--;
  for(U i=0;i<n;){
    U j=i;
    while(j<n && hdr[j]!='/')j++;
    U len=j-i;
    if(!len || (len==1&&hdr[i]=='.') ||
      (len==2&&hdr[i]=='.'&&hdr[i+1]=='.'))return 0;
    for(;i<j;i++) {if((unsigned char)hdr[i]<32)return 0;path[at++]=hdr[i];}
    if(i<n){path[at++]='/';i++;}
  }
  path[at]=0;
  return 1;
}
static __attribute__((noreturn)) void stop(U reason){
  call(1,reason,0,0);
  for(;;){}
}
int main(void){
  int fd=call(5,P("/fixtures/hello.tar"),0,0);
  if(fd<0)stop(10);
  if(call(136,P("/Cellar/hello"),0755,0))stop(11); // actual implicit parent needed by bottle
  U files=0,directories=0,content=0;
  int blank=0;
  for(;;){
    if(!full(fd,hdr,512))stop(12);
    U summed=0;
    for(U i=0;i<512;i++)summed+=(unsigned char)hdr[i];
    if(!summed){if(++blank==2)break;continue;}
    if(blank || !equal(hdr+257,"ustar",5))stop(13);
    U sum=0;
    for(U i=0;i<512;i++)sum+=(i>=148&&i<156)?32:(unsigned char)hdr[i];
    if(oct(hdr+148,8)!=(long)sum||!name())stop(14);
    long size=oct(hdr+124,12),mode=oct(hdr+100,8);
    if(size<0||size>(long)sizeof(bytes)||mode<0)stop(15);
    if(hdr[156]=='5'){
      if(size||call(136,P(path),mode&0777,0))stop(16);
      directories++; continue;
    }
    if(hdr[156]!='0'&&hdr[156]!=0)stop(17);
    if(!full(fd,bytes,size))stop(18);
    int output=call(5,P(path),0xa01,0600); // O_WRONLY | O_CREAT | O_EXCL
    if(output<0)stop(19);
    if(call(3,output,P(back),1)!=-9)stop(20);
    if(!write_full(output,bytes,size)||call(124,output,mode&0777,0)||call(6,output,0,0))stop(21);
    int verify=call(5,P(path),0,0);
    if(verify<0 || call(339,verify,P(statbuf),0))stop(22);
    const unsigned stored_mode=statbuf[4]+((unsigned)statbuf[5]<<8);
    if((stored_mode&0177777)!=(0100000|(mode&0777)))stop(23);
    if(call(4,verify,P(bytes),1)!=-9)stop(24);
    for(U i=0;i<(U)size;){
      U len=(U)size-i>sizeof(back)?sizeof(back):(U)size-i;
      if(!full(verify,back,len)||!equal(bytes+i,back,len))stop(25);
      i+=len;
    }
    if(call(3,verify,P(back),1)||call(6,verify,0,0))stop(26);
    if(call(5,P(path),0xa01,0600)!=-17)stop(27);
    if(!full(fd,back,(512-(size%512))%512))stop(28);
    files++;content+=size;
  }
  if(files!=11||directories!=7||content!=189953)stop(29);
  if(call(5,P("/Cellar/hello/2.12.3/bin/hello/child"),0xa01,0600)!=-20)stop(30);
  int option=call(5,P("/Cellar/storage-negative"),0x202,0600);
  if(option<0||call(4,option,0,1)!=-14||call(4,option,P(bytes),81921)!=-27)stop(31);
  if(call(199,option,10,0)!=10||call(4,option,P("!"),1)!=1||
     call(199,option,0,0)||!full(option,back,11)||back[10]!='!')stop(32);
  for(U i=0;i<10;i++)if(back[i])stop(33);
  if(call(6,option,0,0)||call(6,fd,0,0))stop(34);
  char quota[]="/Cellar/quota-a";
  for(int i=0;i<12;i++){
    quota[14]='a'+i;
    long qfd=call(5,P(quota),0xa01,0600);
    if(i==11){if(qfd!=-28)stop(35);}
    else if(qfd<0||call(6,qfd,0,0))stop(36);
  }
  if(call(5,P("/Cellar/fail/"),0xa01,0600)!=-2)stop(37);

  out("[bottle-deposit] PASS verified 11 files 8 directories 189953 exact bytes/modes, exclusive writes/modes, EFAULT/EFBIG/ENOSPC/sparse gap\n");
  stop(0);
}
