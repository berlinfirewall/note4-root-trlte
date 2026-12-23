#ifndef COMPAT_H
#define COMPAT_H
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <linux/types.h>
#include <errno.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <sys/types.h>
#ifndef PAGE_SIZE
#define PAGE_SIZE 4096
#endif
#endif
