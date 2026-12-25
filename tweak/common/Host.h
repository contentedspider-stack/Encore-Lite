// Which iOS this runs on, and which apps are too new for it. Everything in tweak/ that compares versions goes through here.
//
// Hosts are iOS 16, 17 and 18. An app is adapted when it needs a newer major version than the host has. Apple went from 18 to 26,
// so "newer" is a comparison and never host + 1.
#pragma once
#import <Foundation/Foundation.h>
#include <TargetConditionals.h>
#include <stdlib.h>

enum { kEncoreOldestHost = 16, kEncoreNewestHost = 18 };

static inline int encoreHostMajor(void) {
#if TARGET_OS_OSX
    const char *test = getenv("ENCORE_HOST");       // tweak/tests run the same code on a Mac
    return test ? atoi(test) : 16;
#else
    return (int)NSProcessInfo.processInfo.operatingSystemVersion.majorVersion;
#endif
}

static inline BOOL encoreSupportsHost(void) {
    const int host = encoreHostMajor();
    return host >= kEncoreOldestHost && host <= kEncoreNewestHost;
}

// Does an app with this minimum version need adapting here?
static inline BOOL encoreTooNew(int appMajor) { return appMajor > encoreHostMajor(); }

// Can this iOS open the App Store's encryption of an app with this minimum version? Apps that require iOS 26 come only with
// FairPlay's .v4.supp/.v5.supf files. iOS 16 needs the older ones and its kernel stops the program (docs/RUNTIME.md). Whether iOS 17
// and 18 can use the new ones is not known, so they are treated the same until a phone has shown it. Apps without that encryption are not
// affected: open source ones and the user's own.
static inline BOOL encoreOpensStoreApp(int appMajor) { return appMajor < 26; }

// With a cached 16-byte account credential, software decryption (patcher/fpdecrypt) opens an App Store
// app's FairPlay even when the iOS-16 kernel cannot: it reads the new .v4.supp/.v5.supf records and does
// not need the kernel at all, so iOS-26-only apps become openable too. Without the credential only the
// kernel path is available and this is exactly encoreOpensStoreApp. encore-patch decides haveCredential by
// the credential file; EncoreLaunch reads the flag encore-patch publishes (launch/Waiting.h).
static inline BOOL encoreOpensStoreAppWith(int appMajor, BOOL haveCredential) {
    return haveCredential || encoreOpensStoreApp(appMajor);
}
