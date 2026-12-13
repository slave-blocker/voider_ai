static int selftest() {
    if (address_changed("", "10.0.0.1") || address_changed("10.0.0.1", "10.0.0.1") ||
        !address_changed("10.0.0.1", "10.0.1.1")) {
        return 1;
    }
    if (route_gateway("default via 10.20.30.1 dev eth0 metric 202") != "10.20.30.1" ||
        !route_gateway("default dev eth0").empty()) {
        return 2;
    }
    std::cout << "WAN_SELFTEST_OK\n";
    return 0;
}
