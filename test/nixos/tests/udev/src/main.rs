// SPDX-License-Identifier: MPL-2.0

//! Tests for the systemd-managed udev daemon on Asterinas NixOS.

use std::time::Duration;

use nixos_test_framework::*;

nixos_test_main!();

const MEM_DEVICES: [(&str, u8); 5] = [
    ("null", 3),
    ("zero", 5),
    ("full", 7),
    ("random", 8),
    ("urandom", 9),
];
const RELOAD_RULES: &str =
    "udevadm control --reload --timeout=5 && udevadm control --ping --timeout=5";
const COLDPLUG_MEM: &str = "udevadm trigger --action=add --subsystem-match=mem";
const EVENT_TIMEOUT: Duration = Duration::from_secs(10);

#[nixos_test]
fn systemctl_udevd_running(nixos_shell: &mut Session) -> Result<(), Error> {
    nixos_shell.wait_until_check_matches(
        &CommandCheck::new("systemctl is-active systemd-udevd.service", "active"),
        EVENT_TIMEOUT,
        "systemd-udevd to become active",
    )?;
    check(nixos_shell, "udevadm control --ping --timeout=5")
}

#[nixos_test]
fn udevadm_coldplug_mem_rules(nixos_shell: &mut Session) -> Result<(), Error> {
    let result = (|| {
        // NixOS owns /etc/udev/rules.d. Use a temporary runtime rule instead.
        check(
            nixos_shell,
            r#"udev_rule=; udev_permissions=$(stat -c '%n %u:%g %a' /dev/{null,zero,full,random,urandom}) &&
               mkdir -p /run/udev/rules.d &&
               udev_rule=$(mktemp /run/udev/rules.d/99-zz-asterinas-XXXXXX.rules) &&
               udev_link=${udev_rule##*/} && udev_link=${udev_link%.rules} &&
               printf '%s%s%s\n' 'ACTION=="add", SUBSYSTEM=="mem", KERNEL=="null|zero|full|random|urandom", ENV{ASTERINAS_COLDPLUG}="%k", OWNER:="1", GROUP:="1", MODE:="0640", SYMLINK+="' "$udev_link" '-%k"' > "$udev_rule""#,
        )?;
        // Replay add events for devices that already exist, as at coldplug.
        check(nixos_shell, &format!("{RELOAD_RULES} && {COLDPLUG_MEM}"))?;
        for (name, _) in MEM_DEVICES {
            let command = format!(
                r#"udevadm info --query=property --name=/dev/{name} | grep -Fx 'ASTERINAS_COLDPLUG={name}' &&
                   stat -c '%u:%g:%a' /dev/{name} | grep -Fx 1:1:640 &&
                   test "$(readlink -f "/dev/$udev_link-{name}")" = /dev/{name}"#,
            );
            nixos_shell.wait_until_check_matches(
                &CommandCheck::new(command.replace('\n', " "), ""),
                EVENT_TIMEOUT,
                &format!("coldplug rule to apply to /dev/{name}"),
            )?;
        }
        Ok(())
    })();

    // Reapply the stock rules to clear the property and devlinks. Restore the
    // original permissions even if the retrigger fails or sets no permissions.
    let cleanup = check(
        nixos_shell,
        &format!(
            r#"if [[ -n "$udev_rule" ]]; then (
                 status=0;
                 rm -- "$udev_rule" && {RELOAD_RULES} && timeout 15 {COLDPLUG_MEM} --settle || status=$?;
                 while read -r node owner mode; do
                   chown "$owner" "$node" && chmod "$mode" "$node" || status=1;
                   properties=$(udevadm info --query=property --name="$node") &&
                     [[ "$properties" != *ASTERINAS_COLDPLUG=* && ! -L "/dev/$udev_link-${{node##*/}}" ]] || status=1;
                 done <<< "$udev_permissions";
                 exit "$status";
               ); fi"#,
        ),
    );
    if let Err(error) = &cleanup {
        eprintln!("Failed to clean up the coldplug rule: {error}");
    }
    result.and(cleanup)
}

#[nixos_test]
fn udevadm_processed_mem_events(nixos_shell: &mut Session) -> Result<(), Error> {
    let monitor = BackgroundProcess::new(
        r#"udev_monitor_pid=; udev_log=$(mktemp /run/asterinas-udev-monitor.XXXXXX) && { stdbuf -oL udevadm monitor --udev --property > "$udev_log" 2>&1 & udev_monitor_pid=$!; }"#,
        CommandCheck::new(
            r#"kill -0 "$udev_monitor_pid" && cat "$udev_log""#,
            "UDEV - the event which udev sends out after rule processing",
        ),
        r#"if [[ -n "$udev_monitor_pid" ]]; then kill "$udev_monitor_pid" 2>/dev/null; wait "$udev_monitor_pid" 2>/dev/null; fi; if [[ -n "$udev_log" ]]; then rm -- "$udev_log"; fi"#,
        CommandCheck::new(r#"test ! -e "$udev_log""#, ""),
    );
    nixos_shell.with_background_process(monitor, |nixos_shell| {
        let uuid = Regex::new(r"(?m)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$").unwrap();
        for (name, minor) in MEM_DEVICES {
            let path = format!("/devices/virtual/mem/{name}");
            nixos_shell.run_cmd_and_expect_regex(
                &format!(
                    r#"output=$(timeout 10 udevadm trigger --action=change --uuid --settle /sys{path}) && udev_uuid=${{output%%$'\n'*}} && [[ "$output" == "$udev_uuid"$'\n'"settle $udev_uuid" ]] && printf '%s\n' "$udev_uuid""#,
                ),
                &uuid,
            )?;

            // Require an independent group-2 record for the exact trigger, not
            // merely a successful settle or an unrelated change on this device.
            let command = format!(
                r#"awk -v RS='' -v FS='\n' -v uuid="$udev_uuid" -v path='{path}' -v name='{name}' -v minor='{minor}' '
                   {{ for (i = 2; i <= NF; i++) if ($i == "SYNTH_UUID=" uuid) {{
                        matches++; print;
                        if ($1 !~ /^UDEV[[:space:]]+\[[0-9.]+\] +change / || $1 !~ (" " path " \\(mem\\)$")) next;
                        for (j = 2; j <= NF; j++) field[$j] = 1;
                        if (field["ACTION=change"] && field["DEVPATH=" path] && field["SUBSYSTEM=mem"] &&
                            field["DEVNAME=/dev/" name] && field["MAJOR=1"] && field["MINOR=" minor]) valid++;
                        delete field;
                     }} }}
                   END {{ exit !(matches == 1 && valid == 1) }}' "$udev_log""#,
            );
            nixos_shell.wait_until_check_matches(
                &CommandCheck::new(command.replace('\n', " "), ""),
                EVENT_TIMEOUT,
                &format!("processed event for /dev/{name}"),
            )?;
        }
        Ok(())
    })
}

fn check(nixos_shell: &mut Session, command: &str) -> Result<(), Error> {
    nixos_shell.run_cmd_and_expect_regex(&command.replace('\n', " "), &Regex::new("").unwrap())
}
