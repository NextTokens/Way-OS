/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Bind a real test model before the existing hostile decision battery runs. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/way_decide.h>
#include <linux/way_engine.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct stat st;
	struct way_engine_load load;
	struct way_decide_bind bind = {
		.schema = WAY_DECIDE_OOM, .version = 1,
		.authority = WAY_DECIDE_ADVISE, .threshold = 1,
	};
	struct way_decide_call call = { .request = {
		.schema = WAY_DECIDE_OOM, .version = 1, .count = 2,
		.approved = 3, .rule_choice = 0,
	} };
	struct timespec now;
	void *bytes;
	int source, engine;
	int decide = open("/dev/way-decide", O_RDWR);
	if (argc == 2 && strcmp(argv[1], "--check") == 0) {
		if (decide < 0 || clock_gettime(CLOCK_MONOTONIC, &now)) goto fail;
		call.request.deadline_ns = (unsigned long long)now.tv_sec * 1000000000ULL +
					   now.tv_nsec + 1000000000ULL;
		if (ioctl(decide, WAY_DECIDE_IOC_CALL, &call) ||
		    !call.result.model_id || call.result.reason == WAY_DECIDE_NO_MODEL ||
		    call.result.reason == WAY_DECIDE_BUSY) goto fail;
		printf("WAY-RT3-HELD decision queue recovered id=%llu reason=%u\n",
		       (unsigned long long)call.result.model_id, call.result.reason);
		return 0;
	}
	source = open("stress.waym", O_RDONLY);
	engine = open("/dev/way-engine", O_RDWR);
	if (source < 0 || engine < 0 || decide < 0 || fstat(source, &st) ||
	    st.st_size <= 0 || st.st_size > WAY_ENGINE_MAX_BYTES)
		goto fail;
	bytes = malloc(st.st_size);
	if (!bytes || read(source, bytes, st.st_size) != st.st_size)
		goto fail;
	load = (struct way_engine_load){ .data = (unsigned long)bytes,
		.len = st.st_size };
	if (ioctl(engine, WAY_ENGINE_LOAD, &load))
		goto fail;
	free(bytes);
	bind.engine_fd = engine;
	if (ioctl(decide, WAY_DECIDE_IOC_BIND, &bind))
		goto fail;
	if (clock_gettime(CLOCK_MONOTONIC, &now))
		goto fail;
	call.request.deadline_ns = (unsigned long long)now.tv_sec * 1000000000ULL +
				   now.tv_nsec + 1000000000ULL;
	if (ioctl(decide, WAY_DECIDE_IOC_CALL, &call) ||
	    call.result.reason == WAY_DECIDE_NO_MODEL || !call.result.model_id)
		goto fail;
	printf("WAY-RT3-HELD decision model bound id=%llu reason=%u\n",
	       (unsigned long long)call.result.model_id, call.result.reason);
	return 0;
fail:
	fprintf(stderr, "WAY-RT3-FAILED bind_decide errno=%d\n", errno);
	return 1;
}
