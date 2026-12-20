#import <Foundation/Foundation.h>
#import <Zedcore/Zedcore.h>
#import <Tor/Tor.h>
#import <HevSocks5Tunnel/hev-main.h>
#import <ZedScan/zedscan.h>
#import <Aether/aether.h>

static const char *text(NSString *s) {
    return s.length ? s.UTF8String : "";
}

static NSString *take(char *raw) {
    NSString *value = raw ? [NSString stringWithUTF8String:raw] : @"";
    aether_string_free(raw);
    return value;
}

static uint64_t aetherStart(void) {
    NSString *dir = [NSTemporaryDirectory() stringByAppendingPathComponent:@"zedcheck-aether"];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    setenv("HOME", dir.UTF8String, 1);
    setenv("AETHER_PERF_PROFILE", "low", 1);
    setenv("AETHER_NETSTACK_TCP_RX", "65536", 1);
    setenv("AETHER_NETSTACK_TCP_TX", "32768", 1);
    setenv("AETHER_MAX_CLIENTS", "256", 1);
    NSArray *args = @[@"--bind", @"127.0.0.1:1819", @"--masque", @"--scan", @"turbo", @"--ip", @"v4",
                      @"--quick-reconnect", @"--log-level", @"info",
                      @"--config", [dir stringByAppendingPathComponent:@"aether.toml"]];
    NSData *json = [NSJSONSerialization dataWithJSONObject:args options:0 error:nil];
    NSString *reply = take(aether_core_start([[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding].UTF8String));
    printf("aether start %s\n", text(reply));
    NSDictionary *parsed = [NSJSONSerialization JSONObjectWithData:[reply dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
    return [parsed[@"job"] unsignedLongLongValue];
}

int main(int argc, char *argv[]) {
    @autoreleasepool {
        int hold = argc > 1 ? atoi(argv[1]) : 30;
        printf("xray %s\n", text(Libv2rayCheckVersionX()));
        printf("singbox %s\n", text(LibboxVersion()));
        printf("accel %s\n", text(ZediosCryptoAcceleration()));
        printf("tor %s\n", tor_api_get_provider_version());
        char *scanner = zedscan_version();
        printf("zedscan %s\n", scanner);
        zedscan_string_free(scanner);
        printf("hev %s\n", &hev_socks5_tunnel_main_from_str != NULL ? "linked" : "missing");
        printf("aether %s\n", text(take(aether_version())));

        NSError *error = nil;
        NSString *state = [NSTemporaryDirectory() stringByAppendingPathComponent:@"zedcheck-pt"];
        NSString *ports = ZediosStartTransports(state, &error);
        printf("pt %s %s\n", text(ports), text(error.localizedDescription));

        NSString *config = @"{\"log\":{\"loglevel\":\"warning\"},"
                           @"\"inbounds\":[{\"listen\":\"127.0.0.1\",\"port\":10808,\"protocol\":\"socks\",\"settings\":{\"udp\":true}}],"
                           @"\"outbounds\":[{\"protocol\":\"freedom\"}]}";
        Libv2rayCoreController *core = Libv2rayNewCoreController(nil);
        error = nil;
        BOOL started = [core startLoop:config tunFd:0 error:&error];
        printf("xray start %d %s\n", started, text(error.localizedDescription));
        fflush(stdout);

        uint64_t warp = aetherStart();
        fflush(stdout);

        [NSThread sleepForTimeInterval:hold];

        if (warp) {
            printf("aether job %s\n", text(take(aether_job_poll(warp))));
            take(aether_job_cancel(warp));
            take(aether_job_free(warp));
        }

        printf("memory %s\n", text(ZediosMemoryReport()));
        error = nil;
        [core stopLoop:&error];
        ZediosStopTransports();
        printf("done\n");
        fflush(stdout);
    }
    return 0;
}
