import AppKit
import CoreGraphics
import Foundation

func renderIcon(pixels: Int) -> Data? {
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: pixels,
        pixelsHigh: pixels,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    ) else { return nil }

    guard let ctx = NSGraphicsContext(bitmapImageRep: rep)?.cgContext else { return nil }
    let s = CGFloat(pixels)
    let scale = s / 1024.0
    ctx.scaleBy(x: scale, y: scale)

    // macOS standard icon inset (~100pt on 1024pt canvas)
    let inset: CGFloat = 100.0
    let box = CGRect(x: inset, y: inset, width: 1024.0 - inset * 2, height: 1024.0 - inset * 2)
    let corner: CGFloat = 185.0
    let bgPath = CGPath(roundedRect: box, cornerWidth: corner, cornerHeight: corner, transform: nil)

    // Subtle drop shadow
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -18), blur: 34, color: CGColor(red: 0, green: 0, blue: 0, alpha: 0.28))
    ctx.addPath(bgPath)
    ctx.setFillColor(CGColor(red: 0.04, green: 0.35, blue: 0.45, alpha: 1.0))
    ctx.fillPath()
    ctx.restoreGState()

    // Background gradient (State Grid emerald-teal to deep ocean navy)
    ctx.saveGState()
    ctx.addPath(bgPath)
    ctx.clip()

    let cs = CGColorSpaceCreateDeviceRGB()
    let bgColors = [
        CGColor(red: 0.05, green: 0.62, blue: 0.50, alpha: 1.0),
        CGColor(red: 0.04, green: 0.44, blue: 0.52, alpha: 1.0),
        CGColor(red: 0.03, green: 0.24, blue: 0.40, alpha: 1.0)
    ] as CFArray
    let bgLocs: [CGFloat] = [0.0, 0.52, 1.0]
    if let grad = CGGradient(colorsSpace: cs, colors: bgColors, locations: bgLocs) {
        ctx.drawLinearGradient(
            grad,
            start: CGPoint(x: box.minX, y: box.maxY),
            end: CGPoint(x: box.maxX, y: box.minY),
            options: []
        )
    }

    // Soft top-left radial glow
    let glowColors = [
        CGColor(red: 0.45, green: 0.96, blue: 0.82, alpha: 0.28),
        CGColor(red: 0.45, green: 0.96, blue: 0.82, alpha: 0.0)
    ] as CFArray
    if let glow = CGGradient(colorsSpace: cs, colors: glowColors, locations: [0.0, 1.0]) {
        ctx.drawRadialGradient(
            glow,
            startCenter: CGPoint(x: 310, y: 780),
            startRadius: 0,
            endCenter: CGPoint(x: 310, y: 780),
            endRadius: 520,
            options: [.drawsBeforeStartLocation]
        )
    }

    // Subtle inner bevel stroke
    ctx.addPath(bgPath)
    ctx.setStrokeColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.22))
    ctx.setLineWidth(6.0)
    ctx.strokePath()
    ctx.restoreGState()

    // USB Drive silhouette (centered slightly left-up so badge balances composition)
    let usbX: CGFloat = 335
    let usbY: CGFloat = 250
    let usbW: CGFloat = 304
    let usbH: CGFloat = 415

    // Metallic USB-A connector at top
    let plugW: CGFloat = 186
    let plugH: CGFloat = 128
    let plugRect = CGRect(x: usbX + (usbW - plugW) / 2, y: usbY + usbH - 12, width: plugW, height: plugH)
    let plugPath = CGPath(roundedRect: plugRect, cornerWidth: 22, cornerHeight: 22, transform: nil)

    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 20, color: CGColor(red: 0, green: 0.08, blue: 0.14, alpha: 0.28))
    ctx.addPath(plugPath)
    ctx.setFillColor(CGColor(red: 0.82, green: 0.92, blue: 0.93, alpha: 0.95))
    ctx.fillPath()
    ctx.restoreGState()

    // Two USB connector pin holes
    let pinW: CGFloat = 34
    let pinH: CGFloat = 36
    let pinY: CGFloat = plugRect.midY + 8
    ctx.setFillColor(CGColor(red: 0.06, green: 0.34, blue: 0.44, alpha: 0.88))
    ctx.addPath(CGPath(roundedRect: CGRect(x: plugRect.minX + 38, y: pinY, width: pinW, height: pinH), cornerWidth: 7, cornerHeight: 7, transform: nil))
    ctx.addPath(CGPath(roundedRect: CGRect(x: plugRect.maxX - 38 - pinW, y: pinY, width: pinW, height: pinH), cornerWidth: 7, cornerHeight: 7, transform: nil))
    ctx.fillPath()

    // Main USB body (white card with subtle vertical gradient)
    let bodyRect = CGRect(x: usbX, y: usbY, width: usbW, height: usbH)
    let bodyPath = CGPath(roundedRect: bodyRect, cornerWidth: 58, cornerHeight: 58, transform: nil)

    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -14), blur: 28, color: CGColor(red: 0, green: 0.08, blue: 0.15, alpha: 0.32))
    ctx.addPath(bodyPath)
    ctx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
    ctx.fillPath()
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(bodyPath)
    ctx.clip()
    let bodyColors = [
        CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 1.0),
        CGColor(red: 0.89, green: 0.96, blue: 0.96, alpha: 1.0)
    ] as CFArray
    if let bodyGrad = CGGradient(colorsSpace: cs, colors: bodyColors, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(
            bodyGrad,
            start: CGPoint(x: bodyRect.midX, y: bodyRect.maxY),
            end: CGPoint(x: bodyRect.midX, y: bodyRect.minY),
            options: []
        )
    }
    ctx.restoreGState()

    // Stylized power-grid / lock keyhole emblem inside USB body
    let cx = bodyRect.midX
    let cy = bodyRect.midY + 14

    // Lock shackle
    ctx.saveGState()
    ctx.setStrokeColor(CGColor(red: 0.04, green: 0.44, blue: 0.48, alpha: 1.0))
    ctx.setLineWidth(24)
    ctx.setLineCap(.round)
    let shackle = CGMutablePath()
    shackle.addArc(center: CGPoint(x: cx, y: cy + 32), radius: 46, startAngle: 0, endAngle: .pi, clockwise: false)
    shackle.move(to: CGPoint(x: cx - 46, y: cy + 32))
    shackle.addLine(to: CGPoint(x: cx - 46, y: cy + 4))
    shackle.move(to: CGPoint(x: cx + 46, y: cy + 32))
    shackle.addLine(to: CGPoint(x: cx + 46, y: cy + 4))
    ctx.addPath(shackle)
    ctx.strokePath()

    // Lock body
    let lockRect = CGRect(x: cx - 72, y: cy - 86, width: 144, height: 106)
    let lockPath = CGPath(roundedRect: lockRect, cornerWidth: 24, cornerHeight: 24, transform: nil)
    ctx.addPath(lockPath)
    ctx.setFillColor(CGColor(red: 0.04, green: 0.44, blue: 0.48, alpha: 1.0))
    ctx.fillPath()

    // Subtle lightning bolt cutout in lock body (representing State Grid / Power)
    let bolt = CGMutablePath()
    bolt.move(to: CGPoint(x: cx + 8, y: cy - 8))
    bolt.addLine(to: CGPoint(x: cx - 22, y: cy - 42))
    bolt.addLine(to: CGPoint(x: cx - 2, y: cy - 42))
    bolt.addLine(to: CGPoint(x: cx - 10, y: cy - 72))
    bolt.addLine(to: CGPoint(x: cx + 22, y: cy - 36))
    bolt.addLine(to: CGPoint(x: cx + 2, y: cy - 36))
    bolt.closeSubpath()
    ctx.addPath(bolt)
    ctx.setFillColor(CGColor(red: 0.96, green: 1.0, blue: 0.98, alpha: 1.0))
    ctx.fillPath()
    ctx.restoreGState()

    // Bottom-right verified shield badge
    let badgeCenter = CGPoint(x: 690, y: 318)
    let badgeR: CGFloat = 126
    let badgeCircle = CGPath(ellipseIn: CGRect(x: badgeCenter.x - badgeR, y: badgeCenter.y - badgeR, width: badgeR * 2, height: badgeR * 2), transform: nil)

    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 22, color: CGColor(red: 0, green: 0.12, blue: 0.16, alpha: 0.36))
    ctx.addPath(badgeCircle)
    ctx.setFillColor(CGColor(red: 0.09, green: 0.72, blue: 0.48, alpha: 1.0))
    ctx.fillPath()
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(badgeCircle)
    ctx.clip()
    let badgeColors = [
        CGColor(red: 0.18, green: 0.84, blue: 0.58, alpha: 1.0),
        CGColor(red: 0.06, green: 0.60, blue: 0.40, alpha: 1.0)
    ] as CFArray
    if let bGrad = CGGradient(colorsSpace: cs, colors: badgeColors, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(
            bGrad,
            start: CGPoint(x: badgeCenter.x, y: badgeCenter.y + badgeR),
            end: CGPoint(x: badgeCenter.x, y: badgeCenter.y - badgeR),
            options: []
        )
    }
    ctx.restoreGState()

    // White ring border around badge
    ctx.addPath(badgeCircle)
    ctx.setStrokeColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.92))
    ctx.setLineWidth(12)
    ctx.strokePath()

    // Crisp white checkmark inside badge
    ctx.saveGState()
    let check = CGMutablePath()
    check.move(to: CGPoint(x: badgeCenter.x - 50, y: badgeCenter.y + 4))
    check.addLine(to: CGPoint(x: badgeCenter.x - 14, y: badgeCenter.y - 34))
    check.addLine(to: CGPoint(x: badgeCenter.x + 54, y: badgeCenter.y + 38))
    ctx.addPath(check)
    ctx.setStrokeColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1.0))
    ctx.setLineWidth(24)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.strokePath()
    ctx.restoreGState()

    return rep.representation(using: .png, properties: [:])
}

guard CommandLine.arguments.count >= 2 else {
    fputs("Usage: make_icon <output.iconset>\n", stderr)
    exit(1)
}

let iconsetPath = CommandLine.arguments[1]
let fm = FileManager.default
try? fm.removeItem(atPath: iconsetPath)
try fm.createDirectory(atPath: iconsetPath, withIntermediateDirectories: true)

let specs: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024)
]

for (name, px) in specs {
    guard let data = renderIcon(pixels: px) else {
        fputs("Failed to render \(name)\n", stderr)
        exit(1)
    }
    let outURL = URL(fileURLWithPath: iconsetPath).appendingPathComponent(name)
    try data.write(to: outURL)
}
print("Generated iconset at \(iconsetPath)")
