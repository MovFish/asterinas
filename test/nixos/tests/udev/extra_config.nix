{ lib, pkgs, ... }:
{
  services.udev.enable = lib.mkForce true;
  # systemdMinimal ships no hwdb sources, but NixOS expects hwdb.bin when udev is enabled.
  services.udev.extraHwdb = ''
    # No hardware overrides are needed for these tests.
  '';

  environment.systemPackages = with pkgs; [
    coreutils
    gawk
    gnugrep
  ];
}
