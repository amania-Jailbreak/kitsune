#include <assert.h>
#include <sys/wait.h>
#include <unistd.h>
#define __memset_chk kitsune_checked_memset
#include "zsh_checked.c"
int main(void){
    unsigned char a[4]={1,2,3,4};
    assert(kitsune_checked_memset(a,0x123,2,4)==a);
    assert(a[0]==0x23&&a[1]==0x23&&a[2]==3&&a[3]==4);
    assert(kitsune_checked_memset(a,0x00,0,0)==a&&a[0]==0x23);
    pid_t child=fork();assert(child>=0);
    if(!child){kitsune_checked_memset(a,0,5,4);_exit(100);}
    int status; assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==134);
}
