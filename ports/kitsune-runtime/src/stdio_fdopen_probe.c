/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original guest test. Use build-stdio.sh then link this against its libc. */
typedef struct Stream Stream;
extern int open(const char *,int,...);
extern Stream *fdopen(int,const char *);
extern char *fgets(char *,int,Stream *);
extern int fputs(const char *,Stream *);
extern int fileno(Stream *);
extern int fclose(Stream *);
extern int feof(Stream *);
extern int setvbuf(Stream *,char *,int,unsigned long);
extern int *__error(void);
extern long write(int,const void *,unsigned long);
extern _Noreturn void _exit(int);
#define REF(f) static __typeof__(&f) volatile p_##f = f
REF(open); REF(fdopen); REF(fgets); REF(fputs); REF(fileno); REF(fclose);
REF(feof); REF(setvbuf); REF(__error); REF(write); REF(_exit);
#define CHECK(test, code) do { if (!(test)) p__exit(code); } while (0)
int main(void) {
    const char path[]="/usr/share/kitsune-runtime/fdopen-input";
    const int fd=p_open(path,0);
    CHECK(fd>=3,60);
    CHECK(!p_fdopen(fd,"w")&&*p___error()==9,61);
    Stream *in=p_fdopen(fd,"rb");
    CHECK(in&&p_fileno(in)==fd,62);
    char text[6];
    CHECK(p_fgets(text,6,in)==text&&text[0]=='A'&&text[1]=='\n'&&!text[2],63);
    CHECK(p_fgets(text,6,in)==text&&text[0]=='B'&&!text[1],64);
    CHECK(!p_fgets(text,6,in)&&p_feof(in)&&p_fclose(in)==0,65);
    CHECK(!p_fdopen(fd,"r")&&*p___error()==9,66);
    Stream *out=p_fdopen(1,"wb");
    CHECK(out&&p_setvbuf(out,text,0,sizeof(text))==0,67);
    CHECK(p_fputs("OWN",out)==0&&p_fclose(out)==0,68);
    static const char pass[]="kitsune fdopen/fgets: file, EOF, and descriptor ownership PASS\n";
    CHECK(p_write(2,pass,sizeof(pass)-1)==(long)(sizeof(pass)-1),69);
    p__exit(0);
}
