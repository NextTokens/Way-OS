/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WAY_ASK_QUESTIONS_H
#define WAY_ASK_QUESTIONS_H
#include "protocol.h"
#define WAY_QUESTION_FORM_MAX 96u
int way_question_form(const way_ask_request *q, char out[WAY_QUESTION_FORM_MAX]);
enum way_local_command { WAY_CMD_NONE, WAY_CMD_CPU, WAY_CMD_DRIVES, WAY_CMD_DIAGNOSE, WAY_CMD_PRESSURE };
enum way_local_command way_local_command(const way_ask_request *q);
#endif
