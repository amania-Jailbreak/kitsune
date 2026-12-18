// SPDX-License-Identifier: MIT OR Apache-2.0
// Query the real console descriptor; no invented terminal for a file or pipe.
typedef unsigned long Sizes;
extern int *__error(void);
extern int tcgetattr(int, void *);
extern long kitsune_fd_getpath(int,char *);

int ttyname_r(int fd,char *destination,Sizes length) {
    enum { PATH_LIMIT=1024, INVALID=22, RANGE=34, BAD_FD=9, NOT_TTY=25 };
    if (!destination) return INVALID;
    Sizes attributes[9];
    if (tcgetattr(fd,attributes)<0) {
        int error=*__error();
        return error==BAD_FD?BAD_FD:NOT_TTY;
    }
    char path[PATH_LIMIT];
    long error=kitsune_fd_getpath(fd,path);
    if (error<0) return (int)-error;
    Sizes used=0;
    while (used<PATH_LIMIT && path[used]) used++;
    if (used==PATH_LIMIT || length<=used) return RANGE;
    for (Sizes i=0;i<=used;i++) destination[i]=path[i];
    return 0;
}

char *ttyname(int fd) {
    static char result[1024];
    int error=ttyname_r(fd,result,sizeof(result));
    if (error) { *__error()=error; return 0; }
    return result;
}
