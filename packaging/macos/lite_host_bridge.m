#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#include <stdint.h>

typedef struct {
    const char *status_text;
    const char *toggle_text;
    const char *tooltip;
    int32_t busy;
    int32_t updates_available;
    int32_t mixed_mode;
    int32_t extension_mode;
    int32_t extension_enabled;
} MyproxyLiteMenuState;

enum {
    MYPROXY_LITE_ACTION_OPEN_WINDOW = 1,
    MYPROXY_LITE_ACTION_TOGGLE = 2,
    MYPROXY_LITE_ACTION_APPLY = 3,
    MYPROXY_LITE_ACTION_ABOUT = 4,
    MYPROXY_LITE_ACTION_UPDATES = 5,
    MYPROXY_LITE_ACTION_QUIT = 6,
    MYPROXY_LITE_ACTION_SET_MIXED_MODE = 7,
    MYPROXY_LITE_ACTION_SET_EXTENSION_MODE = 8,
};

typedef void (*MyproxyLiteActionCallback)(int32_t action, int32_t arg);
typedef void (*MyproxyLitePopulateCallback)(void);
typedef void (*MyproxyLiteReadyCallback)(void);
typedef void (*MyproxyLiteMainCallback)(void *ctx);

static MyproxyLiteActionCallback gActionCallback = NULL;
static MyproxyLitePopulateCallback gPopulateCallback = NULL;
static MyproxyLiteReadyCallback gReadyCallback = NULL;
static BOOL gAllowTerminate = NO;
static BOOL gTerminateReplyPending = NO;

static NSImage *MyproxyCreateTemplateIcon(void) {
    NSSize size = NSMakeSize(18.0, 18.0);
    NSImage *image = [NSImage imageWithSize:size
                                    flipped:NO
                             drawingHandler:^BOOL(NSRect dstRect) {
                                 (void)dstRect;
                                 [[NSColor blackColor] setStroke];
                                 NSBezierPath *arc = [NSBezierPath bezierPath];
                                 [arc setLineWidth:2.1];
                                 [arc setLineCapStyle:NSLineCapStyleRound];
                                 // Open C-ring matching the existing tray icon.
                                 [arc appendBezierPathWithArcWithCenter:NSMakePoint(9.0, 9.0)
                                                                 radius:5.8
                                                             startAngle:122.0
                                                               endAngle:58.0
                                                              clockwise:NO];
                                 [arc stroke];
                                 return YES;
                             }];
    [image setTemplate:YES];
    return image;
}

@interface MyproxyLiteHostController : NSObject <NSApplicationDelegate, NSMenuDelegate>
@property(nonatomic, strong) NSStatusItem *statusItem;
@property(nonatomic, strong) NSMenu *menu;
@property(nonatomic, strong) NSMenuItem *statusMenuItem;
@property(nonatomic, strong) NSMenuItem *toggleMenuItem;
@property(nonatomic, strong) NSMenuItem *applyMenuItem;
@property(nonatomic, strong) NSMenuItem *updatesMenuItem;
@property(nonatomic, strong) NSMenuItem *mixedModeMenuItem;
@property(nonatomic, strong) NSMenuItem *extensionModeMenuItem;
@property(nonatomic, strong) NSArray<NSMenuItem *> *mixedModeItems;
@property(nonatomic, strong) NSArray<NSMenuItem *> *extensionModeItems;
@end

static MyproxyLiteHostController *gController = nil;

@implementation MyproxyLiteHostController

- (instancetype)init {
    self = [super init];
    if (self != nil) {
        [self setupMenu];
        [self setupStatusItem];
    }
    return self;
}

- (NSMenu *)buildModeSubmenuWithAction:(SEL)selector itemsOut:(NSArray<NSMenuItem *> **)itemsOut {
    NSMenu *submenu = [[NSMenu alloc] initWithTitle:@""];
    NSArray<NSString *> *titles = @[ @"规则", @"代理", @"全局", @"直连" ];
    NSMutableArray<NSMenuItem *> *items = [NSMutableArray arrayWithCapacity:titles.count];
    for (NSUInteger idx = 0; idx < titles.count; idx++) {
        NSMenuItem *item = [[NSMenuItem alloc] initWithTitle:titles[idx]
                                                      action:selector
                                               keyEquivalent:@""];
        item.target = self;
        item.tag = (NSInteger)idx;
        [submenu addItem:item];
        [items addObject:item];
    }
    *itemsOut = [items copy];
    return submenu;
}

- (void)setupMenu {
    NSMenu *menu = [[NSMenu alloc] initWithTitle:@"MyProxy"];
    menu.autoenablesItems = NO;
    menu.delegate = self;

    self.statusMenuItem = [[NSMenuItem alloc] initWithTitle:@"未连接"
                                                     action:nil
                                              keyEquivalent:@""];
    self.statusMenuItem.enabled = NO;
    [menu addItem:self.statusMenuItem];
    [menu addItem:[NSMenuItem separatorItem]];

    self.toggleMenuItem = [[NSMenuItem alloc] initWithTitle:@"连接"
                                                     action:@selector(handleToggle:)
                                              keyEquivalent:@""];
    self.toggleMenuItem.target = self;
    [menu addItem:self.toggleMenuItem];

    NSMenuItem *openItem = [[NSMenuItem alloc] initWithTitle:@"打开窗口"
                                                      action:@selector(handleOpenWindow:)
                                               keyEquivalent:@""];
    openItem.target = self;
    [menu addItem:openItem];

    [menu addItem:[NSMenuItem separatorItem]];

    NSArray<NSMenuItem *> *mixedItems = nil;
    NSMenu *mixedSubmenu = [self buildModeSubmenuWithAction:@selector(handleMixedMode:)
                                                   itemsOut:&mixedItems];
    self.mixedModeItems = mixedItems;
    self.mixedModeMenuItem = [[NSMenuItem alloc] initWithTitle:@"手动代理模式"
                                                        action:nil
                                                 keyEquivalent:@""];
    self.mixedModeMenuItem.submenu = mixedSubmenu;
    [menu addItem:self.mixedModeMenuItem];

    NSArray<NSMenuItem *> *extItems = nil;
    NSMenu *extSubmenu = [self buildModeSubmenuWithAction:@selector(handleExtensionMode:)
                                                 itemsOut:&extItems];
    self.extensionModeItems = extItems;
    self.extensionModeMenuItem = [[NSMenuItem alloc] initWithTitle:@"系统接管模式"
                                                            action:nil
                                                     keyEquivalent:@""];
    self.extensionModeMenuItem.submenu = extSubmenu;
    [menu addItem:self.extensionModeMenuItem];

    [menu addItem:[NSMenuItem separatorItem]];

    self.applyMenuItem = [[NSMenuItem alloc] initWithTitle:@"应用"
                                                    action:@selector(handleApply:)
                                             keyEquivalent:@""];
    self.applyMenuItem.target = self;
    [menu addItem:self.applyMenuItem];

    NSMenuItem *aboutItem = [[NSMenuItem alloc] initWithTitle:@"关于 MyProxy"
                                                       action:@selector(handleAbout:)
                                                keyEquivalent:@""];
    aboutItem.target = self;
    [menu addItem:aboutItem];

    self.updatesMenuItem = [[NSMenuItem alloc] initWithTitle:@"检查更新"
                                                      action:@selector(handleUpdates:)
                                               keyEquivalent:@""];
    self.updatesMenuItem.target = self;
    [menu addItem:self.updatesMenuItem];

    [menu addItem:[NSMenuItem separatorItem]];

    NSMenuItem *quitItem = [[NSMenuItem alloc] initWithTitle:@"退出"
                                                      action:@selector(handleQuit:)
                                               keyEquivalent:@""];
    quitItem.target = self;
    [menu addItem:quitItem];

    self.menu = menu;
}

- (void)setupStatusItem {
    NSStatusBar *bar = [NSStatusBar systemStatusBar];
    self.statusItem = [bar statusItemWithLength:NSVariableStatusItemLength];
    NSStatusBarButton *button = self.statusItem.button;
    if (button != nil) {
        button.image = MyproxyCreateTemplateIcon();
        button.toolTip = @"MyProxy";
        button.target = self;
        button.action = @selector(handleStatusButtonClick:);
        [button sendActionOn:(NSEventMaskLeftMouseUp | NSEventMaskRightMouseUp)];
    }
}

- (void)handleStatusButtonClick:(id)sender {
    (void)sender;
    NSEvent *event = [NSApp currentEvent];
    BOOL isRightClick = event != nil &&
                        (event.type == NSEventTypeRightMouseUp ||
                         (event.modifierFlags & NSEventModifierFlagControl) != 0);
    if (isRightClick) {
        // menuWillOpen: invokes gPopulateCallback once right before display.
        self.statusItem.menu = self.menu;
        [self.statusItem.button performClick:nil];
        self.statusItem.menu = nil;
    } else if (gActionCallback != NULL) {
        gActionCallback(MYPROXY_LITE_ACTION_OPEN_WINDOW, 0);
    }
}

- (void)menuWillOpen:(NSMenu *)menu {
    (void)menu;
    if (gPopulateCallback != NULL) {
        gPopulateCallback();
    }
}

- (void)applyStateWithStatus:(NSString *)status
                      toggle:(NSString *)toggle
                     tooltip:(NSString *)tooltip
                        busy:(BOOL)busy
            updatesAvailable:(BOOL)updatesAvailable
                   mixedMode:(NSInteger)mixedMode
               extensionMode:(NSInteger)extensionMode
            extensionEnabled:(BOOL)extensionEnabled {
    self.statusMenuItem.title = status;
    self.toggleMenuItem.title = toggle;
    self.toggleMenuItem.enabled = !busy;
    self.applyMenuItem.enabled = !busy;
    self.updatesMenuItem.enabled = updatesAvailable;
    self.mixedModeMenuItem.enabled = !busy;
    self.extensionModeMenuItem.enabled = !busy && extensionEnabled;
    self.extensionModeMenuItem.hidden = !extensionEnabled;
    for (NSMenuItem *item in self.mixedModeItems) {
        item.state = (item.tag == mixedMode) ? NSControlStateValueOn : NSControlStateValueOff;
        item.enabled = !busy;
    }
    for (NSMenuItem *item in self.extensionModeItems) {
        item.state = (item.tag == extensionMode) ? NSControlStateValueOn : NSControlStateValueOff;
        item.enabled = !busy && extensionEnabled;
    }
    if (self.statusItem.button != nil) {
        self.statusItem.button.toolTip = tooltip;
    }
}

- (void)handleOpenWindow:(id)sender {
    (void)sender;
    if (gActionCallback != NULL) {
        gActionCallback(MYPROXY_LITE_ACTION_OPEN_WINDOW, 0);
    }
}

- (void)handleToggle:(id)sender {
    (void)sender;
    if (gActionCallback != NULL) {
        gActionCallback(MYPROXY_LITE_ACTION_TOGGLE, 0);
    }
}

- (void)handleApply:(id)sender {
    (void)sender;
    if (gActionCallback != NULL) {
        gActionCallback(MYPROXY_LITE_ACTION_APPLY, 0);
    }
}

- (void)handleAbout:(id)sender {
    (void)sender;
    if (gActionCallback != NULL) {
        gActionCallback(MYPROXY_LITE_ACTION_ABOUT, 0);
    }
}

- (void)handleUpdates:(id)sender {
    (void)sender;
    if (gActionCallback != NULL) {
        gActionCallback(MYPROXY_LITE_ACTION_UPDATES, 0);
    }
}

- (void)handleQuit:(id)sender {
    (void)sender;
    if (gActionCallback != NULL) {
        gActionCallback(MYPROXY_LITE_ACTION_QUIT, 0);
    }
}

- (void)handleMixedMode:(NSMenuItem *)sender {
    if (gActionCallback != NULL) {
        gActionCallback(MYPROXY_LITE_ACTION_SET_MIXED_MODE, (int32_t)sender.tag);
    }
}

- (void)handleExtensionMode:(NSMenuItem *)sender {
    if (gActionCallback != NULL) {
        gActionCallback(MYPROXY_LITE_ACTION_SET_EXTENSION_MODE, (int32_t)sender.tag);
    }
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    (void)notification;
    if (gReadyCallback != NULL) {
        gReadyCallback();
    }
}

- (BOOL)applicationShouldHandleReopen:(NSApplication *)sender hasVisibleWindows:(BOOL)flag {
    (void)sender;
    (void)flag;
    if (gActionCallback != NULL) {
        gActionCallback(MYPROXY_LITE_ACTION_OPEN_WINDOW, 0);
    }
    return NO;
}

- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)sender {
    (void)sender;
    if (gAllowTerminate) {
        return NSTerminateNow;
    }
    gTerminateReplyPending = YES;
    if (gActionCallback != NULL) {
        gActionCallback(MYPROXY_LITE_ACTION_QUIT, 0);
    }
    return NSTerminateLater;
}

@end

void myproxy_lite_host_run(MyproxyLiteActionCallback action_cb,
                           MyproxyLitePopulateCallback populate_cb,
                           MyproxyLiteReadyCallback ready_cb) {
    @autoreleasepool {
        gActionCallback = action_cb;
        gPopulateCallback = populate_cb;
        gReadyCallback = ready_cb;
        gAllowTerminate = NO;
        gTerminateReplyPending = NO;

        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        gController = [[MyproxyLiteHostController alloc] init];
        app.delegate = gController;
        [app run];
    }
}

void myproxy_lite_host_update_menu(const MyproxyLiteMenuState *state) {
    if (state == NULL) {
        return;
    }
    @autoreleasepool {
        NSString *status = state->status_text ? [NSString stringWithUTF8String:state->status_text] : @"";
        NSString *toggle = state->toggle_text ? [NSString stringWithUTF8String:state->toggle_text] : @"";
        NSString *tooltip = state->tooltip ? [NSString stringWithUTF8String:state->tooltip] : @"MyProxy";
        BOOL busy = state->busy != 0;
        BOOL updates = state->updates_available != 0;
        NSInteger mixedMode = (NSInteger)state->mixed_mode;
        NSInteger extensionMode = (NSInteger)state->extension_mode;
        BOOL extensionEnabled = state->extension_enabled != 0;

        void (^applyBlock)(void) = ^{
            if (gController != nil) {
                [gController applyStateWithStatus:status
                                           toggle:toggle
                                          tooltip:tooltip
                                             busy:busy
                                 updatesAvailable:updates
                                        mixedMode:mixedMode
                                    extensionMode:extensionMode
                                 extensionEnabled:extensionEnabled];
            }
        };
        if ([NSThread isMainThread]) {
            applyBlock();
        } else {
            dispatch_async(dispatch_get_main_queue(), applyBlock);
        }
    }
}

void myproxy_lite_host_show_about(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            [NSApp activateIgnoringOtherApps:YES];
            [NSApp orderFrontStandardAboutPanel:nil];
        }
    });
}

void myproxy_lite_host_show_error_alert(const char *title_cstr, const char *message_cstr) {
    NSString *title = title_cstr ? [NSString stringWithUTF8String:title_cstr] : @"MyProxy";
    NSString *message = message_cstr ? [NSString stringWithUTF8String:message_cstr] : @"";
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            [NSApp activateIgnoringOtherApps:YES];
            NSAlert *alert = [[NSAlert alloc] init];
            alert.alertStyle = NSAlertStyleCritical;
            alert.messageText = title;
            alert.informativeText = message;
            [alert addButtonWithTitle:@"知道了"];
            [alert runModal];
        }
    });
}

void myproxy_lite_host_terminate(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            gAllowTerminate = YES;
            if (gTerminateReplyPending) {
                gTerminateReplyPending = NO;
                [NSApp replyToApplicationShouldTerminate:YES];
            } else {
                [NSApp terminate:nil];
            }
        }
    });
}

void myproxy_lite_host_cancel_terminate(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            if (gTerminateReplyPending) {
                gTerminateReplyPending = NO;
                [NSApp replyToApplicationShouldTerminate:NO];
            }
        }
    });
}

int32_t myproxy_lite_host_activate_pid(int32_t pid) {
    @autoreleasepool {
        NSRunningApplication *app =
            [NSRunningApplication runningApplicationWithProcessIdentifier:(pid_t)pid];
        if (app == nil || app.terminated) {
            return 0;
        }
        [app activateWithOptions:(NSApplicationActivateAllWindows |
                                  NSApplicationActivateIgnoringOtherApps)];
        return 1;
    }
}

void myproxy_lite_host_dispatch_main(MyproxyLiteMainCallback callback, void *ctx) {
    if (callback == NULL) {
        return;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            callback(ctx);
        }
    });
}
