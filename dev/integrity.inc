static int fixture_manifest(const std::string& boot, const std::string& system,
                            const std::string& state, const std::string& out,
                            const std::string& disk) {
    Layout l;
    l.ptuuid = "564f4944";
    l.boot_label = "BOOT";
    l.boot_uuid = "564F-4944";
    l.boot_size = byte_size(boot);
    l.system_label = "SYSTEM";
    l.system_uuid = "11111111-1111-4111-8111-111111111111";
    l.system_size = byte_size(system);
    l.state_label = "STATE";
    l.state_uuid = "22222222-2222-4222-8222-222222222222";
    l.state_size = byte_size(state);
    const std::string bh = sha_file(boot), sh = sha_file(system);
    const std::string mbr = disk.empty() ? "" : mbr_digest(disk);
    if (!hex64(bh) || !hex64(sh) || !l.state_size || (!disk.empty() && !hex64(mbr))) {
        return 60;
    }
    atomic_write(out, manifest_body(l, mbr, bh, sh));
    return 0;
}
