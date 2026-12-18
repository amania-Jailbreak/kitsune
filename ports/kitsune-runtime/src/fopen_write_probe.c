// SPDX-License-Identifier: MIT OR Apache-2.0
typedef __SIZE_TYPE__ Size;
typedef struct Stream Stream;
extern Stream *fopen(const char *,const char *);
extern int fclose(Stream *),fflush(Stream *),fileno(Stream *),feof(Stream *),fgetc(Stream *);
extern Size fread(void *,Size,Size,Stream *),fwrite(const void *,Size,Size,Stream *);
extern long write(int,const void *,Size);
extern int fstat(int,void *),*__error(void);
static void set_umask(unsigned long value) {
    register unsigned long x0 __asm__("x0")=value,x16 __asm__("x16")=60;
    __asm__ volatile("svc #0x80":"+r"(x0):"r"(x16):"cc","memory");
}
static unsigned long at64(const unsigned char *p) {
    unsigned long value=0;
    for(unsigned i=0;i<8;++i)value|=(unsigned long)p[i]<<(i*8);
    return value;
}
int main(void) {
    const char *path="/tmp/stdio-wb-probe";
    _Alignas(8) unsigned char stat[144];
    unsigned char data[9];
    set_umask(027);
    Stream *f=fopen(path,"wb");
    if(!f || fstat(fileno(f),stat) || (((unsigned)stat[4] | ((unsigned)stat[5]<<8))&0777)!=0640) return 40;
    if(fwrite("oldbytes",1,8,f)!=8||fflush(f)||fclose(f))return 41;
    f=fopen(path,"rb");
    if(!f||fread(data,1,9,f)!=8||!feof(f)||data[0]!='o'||data[7]!='s'||fclose(f))return 42;
    f=fopen(path,"w");
    if(!f||fstat(fileno(f),stat)||at64(stat+96)!=0||fwrite("N",1,1,f)!=1||fclose(f))return 43;
    f=fopen(path,"rb");
    if(!f||fread(data,1,9,f)!=1||!feof(f)||data[0]!='N'||fclose(f))return 44;
    if(fopen("/fixture/test","wb")||*__error()!=30)return 45;
    f=fopen("/fixture/test","rb");
    if(!f||fgetc(f)!='i'||fclose(f))return 46;
    if(fopen(path,"a+")||*__error()!=22)return 47;
    static const char marker[]="fopen write: actual create, umask, flush, truncate, exact readback and EROFS PASS\n";
    return write(1,marker,sizeof(marker)-1)==sizeof(marker)-1?0:48;
}
