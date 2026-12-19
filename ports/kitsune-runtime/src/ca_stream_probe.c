// SPDX-License-Identifier: MIT OR Apache-2.0
typedef __SIZE_TYPE__ Size;
typedef struct Stream Stream;
extern Stream *fopen(const char *,const char *);
extern void setbuf(Stream *,char *);
extern int fseek(Stream *,long,int),fclose(Stream *),fgetc(Stream *),feof(Stream *);
extern long ftell(Stream *);
extern long write(int,const void *,Size);
extern int *__error(void);
int main(void) {
    Stream *f=fopen("/fixture/test","rb");
    if(!f)return 30;
    setbuf(f,0);
    if(ftell(f)!=0||fgetc(f)!='i'||ftell(f)!=1)return 31;
    if(fseek(f,0,2)||ftell(f)!=31||fgetc(f)!=-1||!feof(f))return 32;
    if(fseek(f,0,0)||feof(f)||ftell(f)!=0||fgetc(f)!='i')return 33;
    if(fseek(f,0,47)!=-1||*__error()!=22||ftell(f)!=1)return 34;
    if(fclose(f))return 35;
    static const char line[]="CA input stream: actual unbuffered seek, tell and EOF reset PASS\n";
    return write(1,line,sizeof(line)-1)==sizeof(line)-1?0:36;
}
