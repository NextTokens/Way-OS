/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Guest-only outside stimulus: six real native device-authority refusals. */
#include "../../services/compat/way_kernel.h"
#include <fcntl.h>
#include <sys/ioctl.h>
#include <unistd.h>
int main(void)
{
    if (way_kernel_set(WAY_OP_DROP,0)) return 1;
    int fd=open("/dev/way",O_RDONLY);
    if (fd<0) return 1;
    struct way_audit_status s;
    for (int i=0;i<6;++i) if (ioctl(fd,WAY_IOC_AUDIT_STATUS,&s)==0) return 1;
    close(fd);return 0;
}
