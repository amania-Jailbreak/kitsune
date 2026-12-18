/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#ifndef KITSUNE_ZSH_DIRENT_H
#define KITSUNE_ZSH_DIRENT_H
typedef struct KitsuneDir DIR;
struct dirent {
    unsigned long long d_ino;
    unsigned long long d_seekoff;
    unsigned short d_reclen;
    unsigned short d_namlen;
    unsigned char d_type;
    char d_name[1024];
};
DIR *opendir(const char *);
struct dirent *readdir(DIR *);
int closedir(DIR *);
void rewinddir(DIR *);
#endif
