#import <Cocoa/Cocoa.h>

#include "systray_darwin.h"
#include "_cgo_export.h"

// Everything below touches AppKit, so it runs on the main thread. The exported functions are
// called from Go goroutines and dispatch there.

@interface ZenStatusItemController : NSObject
@property(strong) NSStatusItem *statusItem;
@property(strong) NSMenuItem *toggleItem;
@end

@implementation ZenStatusItemController
- (void)open:(id)sender {
  // An app without a Dock icon is never activated by clicking it, so bring it forward here.
  [NSApp activateIgnoringOtherApps:YES];
  zenSystrayOpen();
}
// Runs when the user opens Zen from Finder, Launchpad or Spotlight while it is already running.
- (void)reopen:(NSAppleEventDescriptor *)event withReplyEvent:(NSAppleEventDescriptor *)reply {
  [self open:nil];
}
- (void)toggleProxy:(id)sender {
  zenSystrayToggleProxy();
}
- (void)quit:(id)sender {
  zenSystrayQuit();
}
@end

static ZenStatusItemController *controller;

// shieldImage draws the shield from assets/logo.svg as a template image, which macOS tints to
// match the menu bar.
static NSImage *shieldImage(void) {
  NSImage *image = [NSImage
       imageWithSize:NSMakeSize(18, 18)
             flipped:YES
      drawingHandler:^BOOL(NSRect rect) {
        // The SVG's 20x20 viewBox, scaled to 17pt and centred.
        NSAffineTransform *transform = [NSAffineTransform transform];
        [transform translateXBy:0.5 yBy:0.5];
        [transform scaleBy:0.85];

        NSBezierPath *path = [NSBezierPath bezierPath];
        path.windingRule = NSWindingRuleEvenOdd;
        [path moveToPoint:NSMakePoint(10, 20)];
        [path curveToPoint:NSMakePoint(19, 4.286) controlPoint1:NSMakePoint(16, 16.19) controlPoint2:NSMakePoint(19, 10.952)];
        [path curveToPoint:NSMakePoint(10, 0) controlPoint1:NSMakePoint(17, 4.286) controlPoint2:NSMakePoint(14, 2.857)];
        [path curveToPoint:NSMakePoint(1, 4.286) controlPoint1:NSMakePoint(6, 2.857) controlPoint2:NSMakePoint(3, 4.286)];
        [path curveToPoint:NSMakePoint(10, 20) controlPoint1:NSMakePoint(1, 10.952) controlPoint2:NSMakePoint(4, 16.19)];
        [path closePath];
        [path moveToPoint:NSMakePoint(10, 2.652)];
        [path curveToPoint:NSMakePoint(16.667, 6.071) controlPoint1:NSMakePoint(12.577, 4.386) controlPoint2:NSMakePoint(14.776, 5.532)];
        [path curveToPoint:NSMakePoint(10, 17.368) controlPoint1:NSMakePoint(16.227, 10.698) controlPoint2:NSMakePoint(14.031, 14.424)];
        [path closePath];

        [[NSColor blackColor] setFill];
        [[transform transformBezierPath:path] fill];
        return YES;
      }];
  image.template = YES;
  image.accessibilityDescription = @"Zen";
  return image;
}

static NSMenuItem *menuItem(NSString *title, SEL action) {
  NSMenuItem *item = [[NSMenuItem alloc] initWithTitle:title action:action keyEquivalent:@""];
  item.target = controller;
  return item;
}

void zen_systray_init(const char *tooltip) {
  // Copied here: the Go caller frees the C string as soon as this returns.
  NSString *tip = [NSString stringWithUTF8String:tooltip];
  dispatch_async(dispatch_get_main_queue(), ^{
    if (controller != nil) {
      return;
    }
    controller = [ZenStatusItemController new];

    NSMenu *menu = [NSMenu new];
    menu.autoenablesItems = NO;
    [menu addItem:menuItem(@"Open", @selector(open:))];
    controller.toggleItem = menuItem(@"Start", @selector(toggleProxy:));
    [menu addItem:controller.toggleItem];
    [menu addItem:[NSMenuItem separatorItem]];
    [menu addItem:menuItem(@"Quit", @selector(quit:))];

    NSStatusItem *item = [[NSStatusBar systemStatusBar] statusItemWithLength:NSSquareStatusItemLength];
    item.button.image = shieldImage();
    item.button.toolTip = tip;
    item.menu = menu;
    controller.statusItem = item;

    // By default, reopening the app doesn't show a window that has been hidden since launch.
    [[NSAppleEventManager sharedAppleEventManager] setEventHandler:controller
                                                       andSelector:@selector(reopen:withReplyEvent:)
                                                     forEventClass:kCoreEventClass
                                                        andEventID:kAEReopenApplication];
  });
}

void zen_systray_set_proxy_active(bool active) {
  dispatch_async(dispatch_get_main_queue(), ^{
    controller.toggleItem.title = active ? @"Stop" : @"Start";
  });
}

void zen_systray_remove(void) {
  dispatch_async(dispatch_get_main_queue(), ^{
    if (controller == nil) {
      return;
    }
    [[NSAppleEventManager sharedAppleEventManager] removeEventHandlerForEventClass:kCoreEventClass
                                                                        andEventID:kAEReopenApplication];
    [[NSStatusBar systemStatusBar] removeStatusItem:controller.statusItem];
    controller = nil;
  });
}

// hasOpenWindow reports whether Zen's main window is on screen. The menu bar item lives in a
// window of its own, and dialogs come and go with the main window, so only windows that can
// become main count.
static BOOL hasOpenWindow(void) {
  for (NSWindow *window in NSApp.windows) {
    if (window.isVisible && window.canBecomeMainWindow && ![window isKindOfClass:[NSPanel class]]) {
      return YES;
    }
  }
  return NO;
}

// updateDockIcon shows the Dock icon while the window is open and hides it once the window is
// closed, as menu bar apps do. Closing the window only hides it, so Zen keeps running from the menu
// bar.
static void updateDockIcon(void) {
  BOOL open = hasOpenWindow();
  NSApplicationActivationPolicy policy =
      open ? NSApplicationActivationPolicyRegular : NSApplicationActivationPolicyAccessory;
  if (NSApp.activationPolicy == policy) {
    return;
  }
  [NSApp setActivationPolicy:policy];
  if (open) {
    // Joining the Dock does not activate the app, so the window would stay behind the others.
    [NSApp activateIgnoringOtherApps:YES];
  }
}

void zen_dock_follow_window(void) {
  dispatch_async(dispatch_get_main_queue(), ^{
    // Ordering a window in or out changes its occlusion state. Being covered by other windows does
    // too, but leaves isVisible alone, so hasOpenWindow tells the cases apart.
    [[NSNotificationCenter defaultCenter] addObserverForName:NSWindowDidChangeOcclusionStateNotification
                                                      object:nil
                                                       queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification *note) {
                                                    updateDockIcon();
                                                  }];
    // Covers a launch with the window hidden, which sends no notification.
    updateDockIcon();
  });
}
