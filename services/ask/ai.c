/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Port of the ai builtin in userland/waysh/waysh.c:2382-3260 at a581659e.
 * Label/wait/wrap rules are retained; Unix argv and ioctl replace shell state.
 * Tabs and Unicode formatting controls are additionally shown as text. */
#include "../broker/protocol.h"
#include "../broker/questions.h"
#include "action_route.h"
#include "../compat/way_proc.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static int number(const char *s, uint32_t *n)
{
    if (!s || !*s) return -1;
    uint32_t v=0;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9' || v > (UINT32_MAX - (unsigned)(*s-'0'))/10) return -1;
        v = v*10 + *s-'0';
    }
    *n=v; return 0;
}
static unsigned columns(void)
{
    struct winsize w;
    uint32_t n;
    if (isatty(STDOUT_FILENO)) {
        if (!ioctl(STDOUT_FILENO, TIOCGWINSZ, &w) && w.ws_col) return w.ws_col;
        if (!number(getenv("COLUMNS"), &n) && n > 0 && n <= 10000) return n;
    }
    return 80;
}
/* One display unit, counted conservatively as in the old shell (UTF-8: two
 * cells). Invalid encodings never reach the terminal. */
static unsigned unit(const unsigned char *s, unsigned n, char out[16], unsigned *width)
{
    unsigned c=s[0], len=1, cp=c;
    if (c >= 0x80) {
        if (c >= 0xc2 && c <= 0xdf) { len=2; cp=c & 31; }
        else if (c >= 0xe0 && c <= 0xef) { len=3; cp=c & 15; }
        else if (c >= 0xf0 && c <= 0xf4) { len=4; cp=c & 7; }
        else goto invalid;
        if (len > n) goto invalid;
        for (unsigned i=1; i<len; ++i) {
            if (s[i] < 0x80 || s[i] > 0xbf) goto invalid;
            cp=(cp<<6) | (s[i]&63);
        }
        if ((len==2 && cp<0x80) || (len==3 && cp<0x800) || (len==4 && cp<0x10000) ||
            (cp>=0xd800 && cp<=0xdfff) || cp>0x10ffff) goto invalid;
        if ((cp>=0x80 && cp<=0x9f) || cp==0x061c || (cp>=0x200b && cp<=0x200f) ||
            (cp>=0x2028 && cp<=0x202e) || (cp>=0x2060 && cp<=0x206f) || cp==0xfeff) {
            snprintf(out,16,"\\u%04x",cp); *width=strlen(out); return len;
        }
        memcpy(out,s,len); out[len]=0; *width=2; return len;
    }
    switch (c) {
    case '\t': strcpy(out,"\\t"); break;
    case '\r': strcpy(out,"\\r"); break;
    case '\b': strcpy(out,"\\b"); break;
    case 0x1b: strcpy(out,"\\e"); break;
    default:
        if (c<0x20 || c==0x7f) snprintf(out,16,"\\x%02x",c);
        else { out[0]=c; out[1]=0; }
    }
    *width=strlen(out); return 1;
invalid:
    snprintf(out,16,"\\x%02x",c); *width=4; return 1;
}
static int emit(const char *label, const char *text, unsigned n, unsigned cols)
{
    unsigned lead=strlen(label)+3;
    if (cols < lead+13) {
        fputs("ai: this terminal is too narrow for an answer's label\n",stderr); return -1;
    }
    unsigned room=cols-1-lead, col=0;
    int start=1;
    for (unsigned i=0; i<n;) {
        if (start) { printf("[%s] ",label); start=0; }
        if (text[i]=='\n') { putchar('\n'); start=1; col=0; ++i; continue; }
        char escaped[16]; unsigned width;
        unsigned len=unit((const unsigned char *)text+i,n-i,escaped,&width);
        if (col && col+width>room) { printf("\n[%s] ",label); col=0; }
        fputs(escaped,stdout); col+=width; i+=len;
    }
    if (!start) putchar('\n');
    return ferror(stdout) ? -1 : 0;
}
static const char usage_line[] =
    "usage: ai [--provider NAME] [--model NAME] [--tokens N] [--timeout-ms N] [--brief] [--] QUESTION\n"
    "       ai --assist [GOAL ...]   open an interactive terminal session\n"
    "       ai --assist --receipts | --resume ID   inspect prior steps\n";

/* The controller presents this exact document before it calls the broker. Keep
 * it off argv and preserve the model's JSON without the human renderer's wraps. */
static int assist_proposal(void)
{
    if (isatty(STDIN_FILENO) || isatty(STDOUT_FILENO)) {
        fputs("Use ai --assist in a terminal.\n", stderr);
        return 2;
    }
    way_ask_request q = {.version=WAY_ASK_VERSION, .type=WAY_ASK_INVOKE,
                         .req_id=(uint32_t)getpid()};
    size_t n = fread(q.prompt, 1, sizeof(q.prompt), stdin);
    if (ferror(stdin) || fgetc(stdin) != EOF || n < 2 || q.prompt[0] != '{' || q.prompt[n-1] != '}') {
        fputs("Invalid or oversized assistant request.\n", stderr);
        return 2;
    }
    for (size_t i=0; i<n; ++i) {
        unsigned char c = (unsigned char)q.prompt[i];
        if (c < 0x20 || c > 0x7e) {
            fputs("Assistant requests must use single-line escaped JSON.\n", stderr);
            return 2;
        }
    }
    q.prompt_len = (uint32_t)n;
    q.deadline_ms = way_clock_ms() + WAY_ASK_DECODE_MS;
    way_ask_response r;
    int rc = way_ask_call(WAY_ASK_ROUTE_ENDPOINT, &q, &r, -1);
    if (rc || r.provenance != WAY_ASK_MODEL || (r.flags & WAY_ASK_CUT_LENGTH)) {
        const char *reason = "Provider returned no complete model proposal.";
        if (r.status == WAYLLM_ERR_NOT_CONFIGURED) reason = "AI provider is not configured.";
        else if (r.status == WAYLLM_ERR_DENIED)
            reason = !strncmp(r.error, "AI is off.", 10) ? "The owner's AI settings deny this request." :
                                                         "Provider access was denied.";
        else if (r.status == WAYLLM_ERR_TIMEOUT) reason = "The proposal request timed out.";
        else if (r.status == WAYLLM_ERR_QUOTA_EXCEEDED) reason = "The provider token budget was exceeded.";
        fprintf(stderr, "%s\n", reason);
        return 1;
    }
    return fwrite(r.text, 1, r.text_len, stdout) == r.text_len && !fflush(stdout) ? 0 : 1;
}
int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--assist-propose")) return assist_proposal();
    if (argc >= 3 && !strcmp(argv[1], "--assist") &&
        (!strcmp(argv[2], "--receipts") || !strcmp(argv[2], "--resume"))) {
        argv[1] = "way-assist-receipts";
        execv("/usr/local/lib/way/way_assist_state.py", argv+1);
        fputs("ai: terminal assistant receipts unavailable\n", stderr);
        return 1;
    }
    if ((argc > 1 && !strcmp(argv[1], "--assist")) ||
        (argc == 1 && isatty(STDIN_FILENO) && isatty(STDOUT_FILENO))) {
        char **args = argc > 1 ? argv+1 : argv;
        args[0] = "way-assist";
        execv("/usr/local/lib/way/way-assist", args);
        fputs("ai: terminal assistant is unavailable on this installation\n", stderr);
        return 1;
    }
    if (argc == 2 && !strcmp(argv[1], "--help")) {
        fputs(usage_line, stdout);
        puts("Local examples: show CPU usage | show mounted drives | show resource pressure | diagnose way-w1-harmless");
        return 0;
    }
    way_ask_request q={.version=WAY_ASK_VERSION,.type=WAY_ASK_INVOKE,.req_id=(uint32_t)getpid(),.max_tokens=120};
    uint32_t timeout=WAY_ASK_DECODE_MS;
    int i=1;
    for (; i<argc; ++i) {
        if (!strcmp(argv[i],"--")) { ++i; break; }
        if (strncmp(argv[i],"--",2)) break;
        if (!strcmp(argv[i],"--brief")) { q.flags=WAY_ASK_BRIEF; continue; }
        if (i+1>=argc) goto usage;
        if (!strcmp(argv[i],"--provider")) {
            if (strlen(argv[++i])>=sizeof(q.provider)) goto usage;
            strcpy(q.provider,argv[i]);
        } else if (!strcmp(argv[i],"--model")) {
            if (strlen(argv[++i])>=sizeof(q.model)) goto usage;
            strcpy(q.model,argv[i]);
        } else if (!strcmp(argv[i],"--tokens")) {
            if (number(argv[++i],&q.max_tokens)) goto usage;
        } else if (!strcmp(argv[i],"--timeout-ms")) {
            if (number(argv[++i],&timeout) || !timeout || timeout>WAY_ASK_DECODE_MS) goto usage;
        } else goto usage;
    }
    for (; i<argc; ++i) {
        size_t n=strlen(argv[i]);
        if (q.prompt_len+n+(q.prompt_len!=0)>WAY_ASK_PROMPT_MAX) {
            fputs("ai: question exceeds 3072 bytes\n",stderr); return 2;
        }
        if (q.prompt_len) q.prompt[q.prompt_len++]=' ';
        memcpy(q.prompt+q.prompt_len,argv[i],n); q.prompt_len+=n;
    }
    if (!q.prompt_len) goto usage;
    char service[21];
    int route = way_action_route(q.prompt, q.prompt_len, service);
    if (route < 0) {
        fputs("[AI ERROR] invalid request text\n", stderr); return 2;
    }
    if (route == 1) {
        const char *client = getenv("WAY_ACTION_CLIENT");
        if (!client) client = "/usr/lib/way-agentic/way-action";
        if (client[0] != '/') {
            fputs("[AI ERROR] action client must be an absolute path\n", stderr); return 2;
        }
        puts("[AI NOTICE] requesting service restart; display approval required");
        fflush(stdout);
        execl(client, client, "action", "service.restart", service, (char *)NULL);
        fputs("[AI ERROR] action client unavailable\n", stderr); return 1;
    }
    enum way_local_command command = way_local_command(&q);
    if (command != WAY_CMD_NONE) q.flags |= WAY_ASK_COMMAND_REQUEST;
    unsigned cols=columns();
    if (cols<strlen("[AI MODEL/UNVALIDATED] ")+13) {
        fputs("ai: this terminal is too narrow for an answer's label\n",stderr); return 1;
    }
    printf("ai: waiting for the answer - up to %u ms\n",timeout); fflush(stdout);
    q.deadline_ms=way_clock_ms()+timeout;
    way_ask_response r;
    way_ask_call("way-ask",&q,&r,-1);
    if (r.status) {
        if (r.status == WAYLLM_ERR_NOT_CONFIGURED) {
            emit("AI ERROR", r.error, strlen(r.error), cols); return 3;
        }
        char line[192];
        const char *why=!strcmp(r.error,"wait nearly over on arrival") ?
            "no answer: the model was busy with other requests until this one's wait was nearly over - nothing was asked; try again" : r.error;
        snprintf(line,sizeof(line),"status=%d: %s",r.status,why);
        emit("AI ERROR",line,strlen(line),cols); return 1;
    }
    if (command != WAY_CMD_NONE) {
        if (r.provenance != WAY_ASK_COMMAND_READY) {
            fputs("[AI ERROR] local command acknowledgment unavailable\n", stdout); return 1;
        }
        static const char *const names[] = {
            [WAY_CMD_CPU] = "cpu", [WAY_CMD_DRIVES] = "drives",
            [WAY_CMD_DIAGNOSE] = "diagnose", [WAY_CMD_PRESSURE] = "pressure",
        };
        const char *name = names[command];
        char deadline[32], width[16];
        snprintf(deadline, sizeof(deadline), "%llu", (unsigned long long)q.deadline_ms);
        snprintf(width, sizeof(width), "%u", cols);
        fflush(stdout);
        execl("/usr/local/lib/way/way-system-question", "way-system-question", name, deadline, width,
              (q.flags & WAY_ASK_BRIEF) ? "brief" : "full", (char *)NULL);
        fputs(errno == EACCES ? "[AI ERROR] local system command helper access denied\n" :
              "[AI ERROR] local system command helper is unavailable\n", stdout);
        return 1;
    }
    const char *label;
    switch (r.provenance) {
    case WAY_ASK_LOCAL_FACT: label = "AI LOCAL FACT"; break;
    case WAY_ASK_MODEL: label = "AI MODEL/UNVALIDATED"; break;
#ifdef WAY_ASK_TEST_MOCK
    case WAY_ASK_MOCK: label = "AI MOCK"; break;
#endif
    default:
        fputs("[AI ERROR] answer provenance refused\n", stderr); return 1;
    }
    if (emit(label,r.text,r.text_len,cols)) return 1;
    if (r.flags & WAY_ASK_CUT_LENGTH) {
        const char *notice="answer cut short: length limit reached";
        emit("AI NOTICE",notice,strlen(notice),cols);
    }
    return 0;
usage:
    fputs(usage_line,stderr);
    return 2;
}
