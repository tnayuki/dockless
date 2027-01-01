// Static smoke test for native and emulated RUN. Each platform writes the
// kernel-reported machine type into its own exported image.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>

static int read_marker(const char *path) {
    char buf[64];
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    int ok = fgets(buf, sizeof buf, f) && !strcmp(buf, "native-check");
    return !fclose(f) && ok;
}
static int write_marker(const char *path) {
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    int ok = fputs("native-check", f) >= 0;
    return !fclose(f) && ok;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    if (!strcmp(argv[1], "seed")) {
        return read_marker("/run/secrets/check") && write_marker("/work/marker") &&
               write_marker("/temporary/marker") ? 0 : 5;
    }
    if (!strcmp(argv[1], "verify")) {
        if (fopen("/run/secrets/check", "r") || errno != ENOENT) return 6;
        if (fopen("/temporary/marker", "r") || errno != ENOENT) return 7;
        return read_marker("/work/marker") && write_marker("/verified") ? 0 : 8;
    }
    if (!strcmp(argv[1], "record")) {
        struct utsname name;
        FILE *out = fopen("/arch", "w");
        if (!out || uname(&name) || fprintf(out, "%s\n", name.machine) < 0 || fclose(out)) return 3;
        return 0;
    }
    if (!strcmp(argv[1], "read")) {
        char buf[128];
        FILE *in = fopen("/arch", "r");
        if (!in || !fgets(buf, sizeof buf, in) || fclose(in)) return 4;
        fputs(buf, stdout);
        return 0;
    }
    return 2;
}
