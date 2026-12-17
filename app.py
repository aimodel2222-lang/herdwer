import json
import os
import sys
import time

import objc
from objc import python_method
from AppKit import (
    NSApplication,
    NSApplicationActivationPolicyRegular,
    NSAppearance,
    NSBackingStoreBuffered,
    NSBeep,
    NSBezierPath,
    NSColor,
    NSFont,
    NSFontWeightBold,
    NSGradient,
    NSImage,
    NSMakeRect,
    NSMenu,
    NSMenuItem,
    NSObject,
    NSStatusBar,
    NSTimer,
    NSVariableStatusItemLength,
    NSViewHeightSizable,
    NSViewWidthSizable,
    NSWindow,
    NSWindowStyleMaskClosable,
    NSWindowStyleMaskFullSizeContentView,
    NSWindowStyleMaskMiniaturizable,
    NSWindowStyleMaskResizable,
    NSWindowStyleMaskTitled,
    NSWindowTitleHidden,
)
from Foundation import NSString
from WebKit import WKUserContentController, WKWebView, WKWebViewConfiguration

from sensors import Monitor

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATE_TITLES = {"safe": "آمن", "warning": "تحذير", "danger": "خطر"}


class Bridge(NSObject):
    def userContentController_didReceiveScriptMessage_(self, controller, message):
        body = message.body()
        if body != "ready":
            print("webview:", body, flush=True)


class NavigationDelegate(NSObject):
    def initWithController_(self, controller):
        self = objc.super(NavigationDelegate, self).init()
        if self is None:
            return None
        self.controller = controller
        return self

    def webView_didFinishNavigation_(self, webview, navigation):
        self.controller.start_updates()


class AppDelegate(NSObject):
    def applicationShouldTerminateAfterLastWindowClosed_(self, sender):
        return True


class StatusTarget(NSObject):
    def showWindow_(self, sender):
        controller = getattr(self, "controller", None)
        if controller is not None:
            controller.showWindow_(None)

    def quit_(self, sender):
        NSApplication.sharedApplication().terminate_(None)


class Controller(NSObject):
    def initWithWindow_webView_(self, window, webview):
        self = objc.super(Controller, self).init()
        if self is None:
            return None
        self.window = window
        self.webview = webview
        self.monitor = Monitor()
        self.prev_state = None
        self.last_beep = 0.0
        self.timer = None
        self.status_item = None
        self.status_button = None
        return self

    @python_method
    def start_updates(self):
        if self.timer is None:
            self.timer = NSTimer.scheduledTimerWithTimeInterval_target_selector_userInfo_repeats_(
                2.0, self, b"refresh:", None, True
            )
        self.refresh_(None)

    def showWindow_(self, sender):
        app = NSApplication.sharedApplication()
        self.window.makeKeyAndOrderFront_(None)
        app.activateIgnoringOtherApps_(True)

    @python_method
    def build_status_item(self):
        bar = NSStatusBar.systemStatusBar()
        item = bar.statusItemWithLength_(NSVariableStatusItemLength)
        button = item.button()
        button.setTitle_("—°")
        target = StatusTarget.alloc().init()
        target.controller = self
        button.setTarget_(target)
        button.setAction_(b"showWindow:")
        self.status_item = item
        self.status_button = button
        self.status_target = target

    def refresh_(self, timer):
        try:
            snapshot = self.monitor.sample()
        except Exception as error:
            print("sensor error:", error, flush=True)
            return
        script = "window.update(%s);" % json.dumps(snapshot, ensure_ascii=False)
        self.webview.evaluateJavaScript_completionHandler_(script, None)
        state = snapshot["overall"]
        temp = snapshot["cpu"]["temp"]
        if self.status_button is not None:
            label = "—°" if temp is None else "%d°" % round(temp)
            self.status_button.setTitle_(label)
        if state == "danger":
            now = time.time()
            if self.prev_state != "danger" or now - self.last_beep > 25:
                self.last_beep = now
                NSBeep()
        self.prev_state = state


def build_icon():
    try:
        size = 512.0
        image = NSImage.alloc().initWithSize_((size, size))
        image.lockFocus()
        rect = NSMakeRect(28, 28, 456, 456)
        path = NSBezierPath.bezierPathWithRoundedRect_xRadius_yRadius_(rect, 112, 112)
        start = NSColor.colorWithCalibratedRed_green_blue_alpha_(0.13, 0.83, 0.92, 1.0)
        end = NSColor.colorWithCalibratedRed_green_blue_alpha_(0.20, 0.82, 0.53, 1.0)
        gradient = NSGradient.alloc().initWithStartingColor_endingColor_(start, end)
        gradient.drawInBezierPath_angle_(path, -55.0)
        NSColor.whiteColor().set()
        bulb = NSBezierPath.bezierPathWithOvalInRect_(NSMakeRect(198, 105, 116, 116))
        bulb.fill()
        stem = NSBezierPath.bezierPathWithRoundedRect_xRadius_yRadius_(
            NSMakeRect(226, 186, 60, 214), 30, 30
        )
        stem.fill()
        inner = NSBezierPath.bezierPathWithRoundedRect_xRadius_yRadius_(
            NSMakeRect(246, 232, 20, 140), 10, 10
        )
        NSColor.colorWithCalibratedWhite_alpha_(0.25, 0.35).set()
        inner.fill()
        NSColor.whiteColor().set()
        for y in (300, 336, 372):
            tick = NSBezierPath.bezierPathWithRoundedRect_xRadius_yRadius_(
                NSMakeRect(300, y, 34, 12), 6, 6
            )
            tick.fill()
        image.unlockFocus()
        return image
    except Exception:
        return None


def main():
    html_path = os.path.join(BASE_DIR, "ui.html")
    with open(html_path, "r", encoding="utf-8") as handle:
        html = handle.read()

    app = NSApplication.sharedApplication()
    app.setActivationPolicy_(NSApplicationActivationPolicyRegular)

    appearance = NSAppearance.appearanceNamed_("NSAppearanceNameDarkAqua")
    if appearance is not None:
        app.setAppearance_(appearance)

    style = (
        NSWindowStyleMaskTitled
        | NSWindowStyleMaskClosable
        | NSWindowStyleMaskMiniaturizable
        | NSWindowStyleMaskResizable
        | NSWindowStyleMaskFullSizeContentView
    )
    window = NSWindow.alloc().initWithContentRect_styleMask_backing_defer_(
        NSMakeRect(0, 0, 1280, 828), style, NSBackingStoreBuffered, False
    )
    window.setTitle_("حارس الجهاز")
    window.setTitleVisibility_(NSWindowTitleHidden)
    window.setTitlebarAppearsTransparent_(True)
    window.setBackgroundColor_(
        NSColor.colorWithCalibratedRed_green_blue_alpha_(0.027, 0.043, 0.078, 1.0)
    )
    if appearance is not None:
        window.setAppearance_(appearance)
    window.setMinSize_((980, 640))
    window.center()

    config = WKWebViewConfiguration.alloc().init()
    user_content = WKUserContentController.alloc().init()
    bridge = Bridge.alloc().init()
    user_content.addScriptMessageHandler_name_(bridge, "bridge")
    config.setUserContentController_(user_content)

    webview = WKWebView.alloc().initWithFrame_configuration_(
        window.contentView().bounds(), config
    )
    webview.setAutoresizingMask_(NSViewWidthSizable | NSViewHeightSizable)
    window.contentView().addSubview_(webview)

    controller = Controller.alloc().initWithWindow_webView_(window, webview)
    nav_delegate = NavigationDelegate.alloc().initWithController_(controller)
    webview.setNavigationDelegate_(nav_delegate)
    webview.loadHTMLString_baseURL_(html, None)
    controller.build_status_item()

    menu_bar = NSMenu.alloc().init()
    app_item = NSMenuItem.alloc().initWithTitle_action_keyEquivalent_("حارس الجهاز", None, "")
    menu_bar.addItem_(app_item)
    app_menu = NSMenu.alloc().init()
    app_item.setSubmenu_(app_menu)
    open_item = NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(
        "فتح حارس الجهاز", b"showWindow:", "o"
    )
    open_item.setTarget_(controller)
    app_menu.addItem_(open_item)
    app_menu.addItem_(NSMenuItem.separatorItem())
    quit_item = NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(
        "إنهاء حارس الجهاز", b"terminate:", "q"
    )
    app_menu.addItem_(quit_item)
    app.setMainMenu_(menu_bar)

    delegate = AppDelegate.alloc().init()
    app.setDelegate_(delegate)

    icon = build_icon()
    if icon is not None:
        app.setApplicationIconImage_(icon)

    window.makeKeyAndOrderFront_(None)
    app.activateIgnoringOtherApps_(True)
    app.run()


if __name__ == "__main__":
    main()
