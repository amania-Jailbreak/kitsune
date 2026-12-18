/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original ABI probe: public offsets only; no external SDK source included. */
typedef unsigned long usize;
typedef struct {
    unsigned char *p;
    int r,w;
    short flags,fd;
    struct { unsigned char *base; int capacity; } buf;
    int line_limit;
} File;
_Static_assert(__builtin_offsetof(File,line_limit)==40,"Darwin LP64 prefix");
extern File *__stdoutp,*__stderrp;
extern File *fopen(const char *,const char *);
extern int fclose(File *), fflush(File *), fpurge(File *), setvbuf(File *,char *,int,usize);
extern int __srget(File *), __swbuf(int,File *), fputs(const char *,File *), fputc(int,File *);
extern int ferror(File *), feof(File *);
extern void clearerr(File *);
extern File *kitsune_stdio_standard(unsigned int);
extern void _exit(int);
#define REF(n) static __typeof__(&n) volatile via_##n = n
REF(fopen);
REF(fclose);
REF(fflush);
REF(fpurge);
REF(setvbuf);
REF(__srget);
REF(__swbuf);
REF(fputs);
REF(fputc);
REF(ferror);
REF(feof);
REF(clearerr);
REF(kitsune_stdio_standard);
REF(_exit);
#undef REF
static int put(int c,File *stream) {
    unsigned char b=(unsigned char)c;
    const int remaining=--stream->w;
    if (remaining>=0 || (remaining>=stream->line_limit && b!='\n')) {
        *stream->p++=b;
        return b;
    }
    return via___swbuf(b,stream);
}
static int get(File *stream) {
    return --stream->r>=0 ? *stream->p++ : via___srget(stream);
}
#define CHECK(x,n) do { if (!(x)) return (n); } while (0)
static int probe(void) {
    via_kitsune_stdio_standard(1);
    File *out=__stdoutp,*err=__stderrp;
    CHECK(out && err && out->fd==1 && err->fd==2 && out->w==0,61);
    CHECK(put('U',out)=='U'&&put('N',out)=='N'&&put(':',out)==':'&&out->w==0,62);
    char line[4];
    CHECK(!via_setvbuf(out,line,1,sizeof(line))&&out->buf.base==(unsigned char*)line
          &&out->buf.capacity==4&&out->w==0&&out->line_limit==-4,63);
    CHECK(put('x',out)=='x'&&out->p==out->buf.base+1&&out->w==-1&&line[0]=='x',64);
    CHECK(put('y',out)=='y'&&out->w==-2&&line[1]=='y',65);
    CHECK(put('\n',out)=='\n'&&out->p==out->buf.base&&out->w==0,66);

    char full[3];
    CHECK(!via_setvbuf(out,full,0,sizeof(full))&&out->w==3,67);
    CHECK(put('F',out)=='F'&&put('B',out)=='B'&&put(':',out)==':'&&out->w==0,68);
    CHECK(put('o',out)=='o' && full[0]=='o'&&out->w==2,69);
    CHECK(via_fputc('k',out)=='k'&&out->w==1&&!via_fflush(out)&&out->w==3,70);
    CHECK(put('X',out)=='X'&&!via_fpurge(out)&&out->w==3,71);
    CHECK(put('\n',out)=='\n'&&!via_fflush(0),72);

    File *in=via_fopen("/usr/share/kitsune-runtime/stdio-input","rb");
    CHECK(in&&get(in)=='A'&&get(in)==255&&get(in)=='B'&&in->r==0,73);
    CHECK(get(in)==-1&&in->r==0&&(in->flags&32)&&via_feof(in),74);
    CHECK(put('Z',in)==-1 && in->w==0&&(in->flags&64)&&via_ferror(in),75);
    via_clearerr(in);
    CHECK(!(in->flags&(32|64))&&!via_fclose(in),76);
    CHECK(via_fputs("kitsune stdio: Darwin inline FILE prefix PASS\n",out)==0&&!via_fflush(0),77);
    return 0;
}

int main(void) { via__exit(probe()); for (;;) {} }
