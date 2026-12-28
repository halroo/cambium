// SPDX-License-Identifier: MIT
#include <err.h>
#include <stdio.h>
#include <string.h>

#include "a2251-prep.h"

static void usage(void)
{
    fprintf(stderr,
            "usage: a2251-prep <command> [options]\n"
            "\n"
            "commands:\n"
            "  compose-system   --root / --out .darwin-system.img [--size-gib 24]\n"
            "  compose-preboot  --cryptex-os <dir> --cryptex-app <dir> --out .darwin-preboot.img [--size-gib 8]\n"
            "  init-data        --root / --dev <part_or_img> [--size-gib N] [--inject <src>:/<name> ...]\n"
            "  inject-data      --dev <part_or_img> --inject <src>:/<name> [--inject <src>:/<name> ...]\n"
            "  inject-wifi      --wifi-dir /usr/share/firmware/wifi --drivers-img Drivers.img\n"
            "  verity-seal      --data <img_path> --salt <64hex> [--hash-out <detached.hash> | --append]\n"
            "  pack-initrd-tail --platform-tc <p> --sys-tc <p> --app-tc <p> --sys-geom \"<b r s>\"\n"
            "                   --pre-geom \"<b r s>\" --drv-geom \"<b r s>\" --drv-bytes <N> --out <cpio>\n");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage();
        return 2;
    }
    a2251_set_prog_path(argv[0]);

    const char *cmd = argv[1];
    if (strcmp(cmd, "-h") == 0 || strcmp(cmd, "--help") == 0) {
        usage();
        return 0;
    }
    if (strcmp(cmd, "compose-system") == 0)
        return a2251_cmd_compose_system(argc - 1, argv + 1);
    if (strcmp(cmd, "compose-preboot") == 0)
        return a2251_cmd_compose_preboot(argc - 1, argv + 1);
    if (strcmp(cmd, "init-data") == 0)
        return a2251_cmd_init_data(argc - 1, argv + 1);
    if (strcmp(cmd, "inject-data") == 0)
        return a2251_cmd_inject_data(argc - 1, argv + 1);
    if (strcmp(cmd, "inject-wifi") == 0)
        return a2251_cmd_inject_wifi(argc - 1, argv + 1);
    if (strcmp(cmd, "verity-seal") == 0)
        return a2251_cmd_verity_seal(argc - 1, argv + 1);
    if (strcmp(cmd, "pack-initrd-tail") == 0)
        return a2251_cmd_pack_initrd_tail(argc - 1, argv + 1);

    usage();
    errx(2, "unknown command: %s", cmd);
}
