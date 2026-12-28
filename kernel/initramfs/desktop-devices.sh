#!/bin/busybox sh
# SPDX-License-Identifier: MIT
# Set up display device readiness and Darwin input evdev aliases.
set -eu
bb=/bin/busybox
$bb mkdir -p /dev/pts
$bb mount -t devpts -o mode=0620,ptmxmode=0666 devpts /dev/pts

bind_input_aliases() {
    for device in /dev/input/event*; do
        [ -c "$device" ] || continue
        sys=/sys/class/input/${device##*/}/device
        [ -d "$sys" ] || continue
        name=""
        [ ! -r "$sys/name" ] || read -r name < "$sys/name"
        alias=""
        case "$name" in
            *keyboard*|*Keyboard*|*KEYBOARD*|*kbd*|*Kbd*) alias=/dev/usb_hid_kbd ;;
        esac
        if [ -z "$alias" ] && [ -r "$sys/capabilities/rel" ]; then
            read -r rel < "$sys/capabilities/rel"
            last_rel=${rel##* }
            if [ "$((0x${last_rel:-0} & 3))" -eq 3 ]; then
                alias=/dev/usb_hid_mouse
            fi
        fi
        if [ -z "$alias" ] && [ -r "$sys/capabilities/abs" ] && [ -r "$sys/properties" ]; then
            read -r abs < "$sys/capabilities/abs"
            read -r props < "$sys/properties"
            last_abs=${abs##* }
            last_props=${props##* }
            if [ "$((0x${last_abs:-0} & 3))" -eq 3 ] && [ "$((0x${last_props:-0} & 2))" -eq 0 ]; then
                alias=/dev/usb_hid_mouse
            fi
        fi
        if [ -z "$alias" ] && [ -r "$sys/capabilities/key" ]; then
            read -r keys < "$sys/capabilities/key"
            last_key=${keys##* }
            # KEY_ENTER (28) + KEY_A (30) live in the lowest 64-bit word.
            if [ "$((0x${last_key:-0} & 0x50000000))" -eq "$((0x50000000))" ]; then
                alias=/dev/usb_hid_kbd
            fi
        fi
        [ -n "$alias" ] && [ ! -c "$alias" ] || continue
        : > "$alias"
        $bb mount -o bind "$device" "$alias"
    done
}

have_display=0
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    bind_input_aliases
    # Firmware framebuffer handoff may leave a hole at DRM minor zero.
    have_display=0
    for display in /dev/dri/card[0-9]* /dev/fb[0-9]*; do
        [ -c "$display" ] || continue
        have_display=1
        break
    done
    if [ "$have_display" -eq 1 ] && [ -c /dev/usb_hid_mouse ] && [ -c /dev/usb_hid_kbd ]; then
        break
    fi
    # Stop waiting early on bare metal once display is ready and at least 2s elapsed for USB HID.
    if [ "$have_display" -eq 1 ] && [ "$attempt" -ge 3 ]; then
        break
    fi
    $bb sleep 1
done

[ "$have_display" -eq 1 ] || {
    echo 'darwin-boot: no DRM or framebuffer device available' >&2
    exit 1
}
if [ ! -c /dev/usb_hid_mouse ] || [ ! -c /dev/usb_hid_kbd ]; then
    echo 'darwin-boot: note: keyboard or pointer absent at early boot; live hotplug remains active via macho-hid' >&2
fi
