// +[MTGDeviceHandler hasEmbeddedMobileProvision] @ 0x7a9e70
// SDK: Mintegral (TheymesSdk)
// Purpose: Simple presence check for embedded.mobileprovision

bool MTGDeviceHandler_hasEmbeddedMobileProvision(void)
{
    NSBundle *bundle = [NSBundle mainBundle];
    NSString *path = [bundle pathForResource:@"embedded" ofType:@"mobileprovision"];
    return (path != nil);
    // true  → dev / ad-hoc / enterprise / TestFlight build
    // false → App Store build (file not included in App Store IPA)
}
