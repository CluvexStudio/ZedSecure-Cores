#import <Foundation/Foundation.h>
#import <Zedcore/Zedcore.h>
#import <Tor/Tor.h>
#import <HevSocks5Tunnel/hev-main.h>
#import <ZedScan/zedscan.h>

static const char *text(NSString *s) {
    return s.length ? s.UTF8String : "";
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

        [NSThread sleepForTimeInterval:hold];

        printf("memory %s\n", text(ZediosMemoryReport()));
        error = nil;
        [core stopLoop:&error];
        ZediosStopTransports();
        printf("done\n");
        fflush(stdout);
    }
    return 0;
}
