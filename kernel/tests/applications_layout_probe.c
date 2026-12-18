// SPDX-License-Identifier: MIT OR Apache-2.0
// CLI-only root layout and read-only app staging refusal; not an installer.
typedef unsigned long U;
typedef struct { U value; unsigned carry; } Result;
static Result bsd(U number,U a,U b,U c) {
    register U x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c;
    register U x16 __asm__("x16")=number;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[carry],cs" :
                     "+r"(x0),[carry]"=&r"(carry) : "r"(x1),"r"(x2),"r"(x16) : "cc","memory");
    return (Result){x0,carry};
}
static int result(Result r,U value,int error) {
    return r.value==value && r.carry==(unsigned)error;
}
__attribute__((noreturn)) static void stop(U status) {
    bsd(1,status,0,0); for(;;){}
}
#define CHECK(test,code) do { if (!(test)) stop(code); } while (0)
static const char applications[]="/Applications";
static const char staged[]="/tmp/KitsuneLayoutProbe.app";
static const char target[]="/Applications/KitsuneLayoutProbe.app";
static const char plist[]="/tmp/KitsuneLayoutProbe.app/Contents/Info.plist";
static const char novel[]="/Applications/New.app";
static const char message[]="APPLICATIONS PATH AND STAGING REFUSALS PASS\n";
__attribute__((noreturn)) void probe(void) {
    unsigned char statbuf[144] __attribute__((aligned(8)));
    CHECK(result(bsd(190,(U)applications,(U)statbuf,0),0,0),11);
    unsigned mode=statbuf[4]|(unsigned)statbuf[5]<<8;
    CHECK(mode==0040755,12); // Real directory (not a dangling alias), root layout mode.
    CHECK(result(bsd(12,(U)applications,0,0),0,0),13);
    CHECK(result(bsd(188,(U)staged,(U)statbuf,0),0,0),14);
    CHECK(result(bsd(188,(U)target,(U)statbuf,0),2,1),15);
    CHECK(result(bsd(128,(U)staged,(U)target,0),30,1),16);
    CHECK(result(bsd(136,(U)novel,0755,0),30,1),17);
    CHECK(result(bsd(57,(U)target,(U)novel,0),30,1),18);
    CHECK(result(bsd(15,(U)applications,0777,0),30,1),19);
    CHECK(result(bsd(188,(U)target,(U)statbuf,0),2,1),20);
    CHECK(result(bsd(190,(U)novel,(U)statbuf,0),2,1),21);
    Result fd=bsd(5,(U)plist,0,0);
    CHECK(!fd.carry,22);
    char bytes[5];
    CHECK(result(bsd(3,fd.value,(U)bytes,sizeof(bytes)),5,0),23);
    CHECK(bytes[0]=='<'&&bytes[1]=='?'&&bytes[2]=='x'&&bytes[3]=='m'&&bytes[4]=='l',24);
    CHECK(result(bsd(6,fd.value,0,0),0,0),25);
    CHECK(result(bsd(4,1,(U)message,sizeof(message)-1),sizeof(message)-1,0),26);
    stop(0);
}
