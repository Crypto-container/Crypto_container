from PIL import Image, ImageDraw, ImageFilter

S = 1024  # рисуем крупно, затем уменьшаем (сглаживание)

def lerp(a, b, t): return tuple(int(a[i] + (b[i]-a[i])*t) for i in range(3))

# фон: скруглённый квадрат с диагональным градиентом
bg = Image.new("RGBA", (S, S), (0, 0, 0, 0))
grad = Image.new("RGBA", (S, S))
px = grad.load()
c1, c2 = (16, 42, 84), (24, 128, 150)
for y in range(S):
    for x in range(S):
        px[x, y] = lerp(c1, c2, (x + y) / (2*S)) + (255,)
mask = Image.new("L", (S, S), 0)
ImageDraw.Draw(mask).rounded_rectangle((24, 24, S-24, S-24), radius=210, fill=255)
bg.paste(grad, (0, 0), mask)

d = ImageDraw.Draw(bg)

# «контейнер»: рамка-ящик на заднем плане
d.rounded_rectangle((150, 330, 874, 880), radius=70, outline=(255,255,255,70), width=14)

# тень замка
shadow = Image.new("RGBA", (S, S), (0,0,0,0))
ImageDraw.Draw(shadow).rounded_rectangle((262, 470, 762, 900), radius=70, fill=(0,0,0,140))
shadow = shadow.filter(ImageFilter.GaussianBlur(26))
bg = Image.alpha_composite(bg, shadow)
d = ImageDraw.Draw(bg)

# дужка замка
d.arc((322, 170, 702, 650), start=180, end=360, fill=(236, 242, 248, 255), width=70)
d.rectangle((322, 360, 392, 520), fill=(236, 242, 248, 255))
d.rectangle((632, 360, 702, 520), fill=(236, 242, 248, 255))

# корпус замка
d.rounded_rectangle((262, 470, 762, 880), radius=70, fill=(255, 196, 61, 255))
d.rounded_rectangle((262, 470, 762, 560), radius=70, fill=(255, 214, 102, 255))
d.rectangle((262, 520, 762, 560), fill=(255, 214, 102, 255))

# замочная скважина
d.ellipse((452, 600, 572, 720), fill=(40, 30, 10, 255))
d.polygon([(497, 700), (527, 700), (547, 810), (477, 810)], fill=(40, 30, 10, 255))

# блик
d.rounded_rectangle((300, 600, 330, 800), radius=15, fill=(255,255,255,70))

img = bg.resize((512, 512), Image.LANCZOS)
img.save("icon_preview.png")
img.save("icon.ico", format="ICO",
         sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])
print("ok")
