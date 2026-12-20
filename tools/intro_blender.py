"""Renderizza l'intro 3D di NetRADAR SOC con Blender 5.x (scena tutta originale, generata da codice).

  blender -b --factory-startup -P tools/intro_blender.py -- netradar/web/intro.mp4
  blender -b --factory-startup -P tools/intro_blender.py -- cartella 40 100 200     (solo quei fotogrammi, in PNG)
"""

import math
import os
import random
import sys

import bpy
from mathutils import Vector

ARGS = sys.argv[sys.argv.index("--") + 1:]
OUTPUT, STILLS = os.path.abspath(ARGS[0]), [int(a) for a in ARGS[1:]]
FPS, END = 30, 300
random.seed(2026)

bpy.ops.wm.read_factory_settings(use_empty=True)
scene = bpy.context.scene
scene.render.fps, scene.frame_start, scene.frame_end = FPS, 1, END
scene.render.resolution_x, scene.render.resolution_y = 1920, 1080

CYAN, GREEN, RED = (0.06, 0.65, 1.0), (0.03, 0.9, 0.42), (1.0, 0.015, 0.04)
WHITE, AMBER, VIOLET = (0.85, 0.93, 1.0), (1.0, 0.45, 0.02), (0.3, 0.12, 1.0)


def material(name, color, strength, alpha=1.0):
    mat = bpy.data.materials.new(name)
    mat.use_nodes = True
    nodes, links = mat.node_tree.nodes, mat.node_tree.links
    nodes.clear()
    out = nodes.new("ShaderNodeOutputMaterial")
    emission = nodes.new("ShaderNodeEmission")
    emission.inputs["Color"].default_value = (*color, 1)
    emission.inputs["Strength"].default_value = strength
    if alpha >= 1.0:
        links.new(emission.outputs[0], out.inputs[0])
    else:
        mix, clear = nodes.new("ShaderNodeMixShader"), nodes.new("ShaderNodeBsdfTransparent")
        mix.inputs[0].default_value = alpha
        links.new(clear.outputs[0], mix.inputs[1])
        links.new(emission.outputs[0], mix.inputs[2])
        links.new(mix.outputs[0], out.inputs[0])
        mat.surface_render_method = "BLENDED"
    return mat


def mesh(name, vertices, faces, mat, parent=None):
    data = bpy.data.meshes.new(name)
    data.from_pydata(vertices, [], faces)
    data.materials.append(mat)
    obj = bpy.data.objects.new(name, data)
    scene.collection.objects.link(obj)
    obj.parent = parent
    return obj


def empty(name, location=(0, 0, 0)):
    obj = bpy.data.objects.new(name, None)
    obj.location = location
    scene.collection.objects.link(obj)
    return obj


def ring(radius, width, mat, z=0.0, start=0.0, sweep=math.tau, parent=None, segments=160):
    count = max(4, int(segments * sweep / math.tau))
    verts, faces = [], []
    for i in range(count + 1):
        a = start + sweep * i / count
        for r in (radius - width / 2, radius + width / 2):
            verts.append((math.cos(a) * r, math.sin(a) * r, z))
    for i in range(count):
        faces.append((2 * i, 2 * i + 1, 2 * i + 3, 2 * i + 2))
    return mesh("ring", verts, faces, mat, parent)


def bar(p1, p2, width, mat, parent=None):
    a, b = Vector(p1), Vector(p2)
    side = (b - a).cross(Vector((0, 0, 1))).normalized() * width / 2
    return mesh("bar", [a - side, a + side, b + side, b - side], [(0, 1, 2, 3)], mat, parent)


def sphere(location, radius, mat, parent=None):
    verts = [(radius, 0, 0), (-radius, 0, 0), (0, radius, 0), (0, -radius, 0), (0, 0, radius), (0, 0, -radius)]
    faces = [(0, 2, 4), (2, 1, 4), (1, 3, 4), (3, 0, 4), (2, 0, 5), (1, 2, 5), (3, 1, 5), (0, 3, 5)]
    obj = mesh("node", verts, faces, mat, parent)
    mod = obj.modifiers.new("smooth", "SUBSURF")
    mod.levels = mod.render_levels = 2
    obj.location = location
    return obj


def key(obj, frame, **values):
    for name, value in values.items():
        setattr(obj, name, value)
        obj.keyframe_insert(name, frame=frame)


def pop(obj, frame, size=1.0, over=1.25):
    key(obj, 1, scale=(0, 0, 0))
    key(obj, frame, scale=(0, 0, 0))
    key(obj, frame + 7, scale=(size * over,) * 3)
    key(obj, frame + 13, scale=(size,) * 3)


def show(obj, first, last=END):
    for frame, hidden in ((1, first > 1), (first, False), (last, True)):
        obj.hide_render = obj.hide_viewport = hidden
        obj.keyframe_insert("hide_render", frame=frame)
        obj.keyframe_insert("hide_viewport", frame=frame)


def glow_key(mat, frame, strength):
    socket = mat.node_tree.nodes["Emission"].inputs["Strength"]
    socket.default_value = strength
    socket.keyframe_insert("default_value", frame=frame)


# ------------------------------------------------------------------ cielo
world = bpy.data.worlds.new("w")
scene.world = world
world.use_nodes = True
background = world.node_tree.nodes["Background"]
links = world.node_tree.links
coords = world.node_tree.nodes.new("ShaderNodeTexCoord")
noise = world.node_tree.nodes.new("ShaderNodeTexNoise")
noise.inputs["Scale"].default_value, noise.inputs["Detail"].default_value, noise.inputs["Roughness"].default_value = 2.2, 8.0, 0.62
links.new(coords.outputs["Generated"], noise.inputs["Vector"])
nebula = world.node_tree.nodes.new("ShaderNodeValToRGB")
links.new(noise.outputs["Fac"], nebula.inputs[0])
stops = nebula.color_ramp.elements
stops[0].position, stops[0].color = 0.42, (0.0005, 0.0015, 0.006, 1)
stops[1].position, stops[1].color = 0.78, (0.03, 0.012, 0.07, 1)
stops.new(0.58).color = (0.002, 0.018, 0.04, 1)
links.new(nebula.outputs[0], background.inputs["Color"])

stars = material("stars", WHITE, 2.0)
verts, faces = [], []
for _ in range(1400):
    direction = Vector((random.gauss(0, 1), random.gauss(0, 1), random.gauss(0, 0.7))).normalized()
    p, s, base = direction * random.uniform(55, 90), random.uniform(0.03, 0.11), len(verts)
    verts += [p + Vector(v) * s for v in ((1, 0, 0), (-1, 0, 0), (0, 1, 0), (0, -1, 0), (0, 0, 1), (0, 0, -1))]
    faces += [tuple(base + i for i in f) for f in ((0, 2, 4), (2, 1, 4), (1, 3, 4), (3, 0, 4), (2, 0, 5), (1, 2, 5), (3, 1, 5), (0, 3, 5))]
star_field = mesh("stars", verts, faces, stars)
key(star_field, 1, rotation_euler=(0, 0, 0))
key(star_field, END, rotation_euler=(0, 0, 0.16))

# ------------------------------------------------------------------ radar
radar = empty("radar")
ring_cyan = material("rc", CYAN, 3.0)
ring_green = material("rg", GREEN, 1.4)
tick = material("tick", CYAN, 1.6)
face = material("face", (0.004, 0.09, 0.1), 0.6, 0.55)

disc = mesh("disc", [(0, 0, -0.03)] + [(math.cos(a) * 6, math.sin(a) * 6, -0.03) for a in (math.tau * i / 96 for i in range(96))],
            [(0, 1 + i, 1 + (i + 1) % 96) for i in range(96)], face, radar)
pop(disc, 4, over=1.04)
for index, (radius, width, mat) in enumerate(((6.0, 0.075, ring_cyan), (4.6, 0.03, ring_green), (3.2, 0.03, ring_green),
                                               (1.8, 0.03, ring_green), (0.55, 0.06, ring_cyan))):
    pop(ring(radius, width, mat, parent=radar), 3 + index * 6, over=1.1)
for i in range(12):
    a = math.tau * i / 12
    spoke = bar((math.cos(a) * 0.55, math.sin(a) * 0.55, 0), (math.cos(a) * 6, math.sin(a) * 6, 0), 0.014, ring_green, radar)
    pop(spoke, 18 + i, over=1.0)
for i in range(120):
    a, long = math.tau * i / 120, i % 10 == 0
    r1, r2 = 6.15, 6.55 if long else 6.32
    t = bar((math.cos(a) * r1, math.sin(a) * r1, 0), (math.cos(a) * r2, math.sin(a) * r2, 0), 0.05 if long else 0.022, tick, radar)
    show(t, 14 + i // 6)
arcs = empty("arcs")
for q in range(4):
    ring(7.1, 0.11, ring_cyan, start=q * math.pi / 2 + 0.3, sweep=0.95, parent=arcs)
    ring(7.45, 0.025, ring_green, start=q * math.pi / 2 - 0.25, sweep=0.6, parent=arcs)
pop(arcs, 26, over=1.12)
key(arcs, 1, rotation_euler=(0, 0, 0))
key(arcs, END, rotation_euler=(0, 0, 1.3))

sweep = empty("sweep", (0, 0, 0.02))
for i in range(36):
    strength = (1 - i / 36) ** 2
    wedge = material(f"w{i}", GREEN, 2.2, max(0.015, 0.55 * strength))
    a0, a1 = i * 0.038, (i + 1) * 0.038
    mesh("wedge", [(0, 0, 0), (math.cos(a0) * 6, math.sin(a0) * 6, 0), (math.cos(a1) * 6, math.sin(a1) * 6, 0)], [(0, 1, 2)], wedge, sweep)
bar((0, 0, 0.02), (6, 0, 0.02), 0.06, material("edge", (0.6, 1.0, 0.85), 6.0), sweep)
for obj in sweep.children:
    show(obj, 30)
for i, frame in enumerate(range(1, END + 1, 1)):
    sweep.rotation_euler = (0, 0, -frame * math.tau / 75)
    sweep.keyframe_insert("rotation_euler", frame=frame)

# contatti: si accendono uno dopo l'altro, uno e' una minaccia
node_colors = [CYAN, AMBER, GREEN, VIOLET, WHITE, CYAN, GREEN]
for i, (angle, distance) in enumerate(((0.5, 4.1), (1.7, 2.6), (2.7, 5.0), (3.6, 3.4), (4.4, 4.9), (5.3, 2.3), (6.0, 5.2))):
    mat = material(f"n{i}", node_colors[i], 5.0)
    position = (math.cos(angle) * distance, math.sin(angle) * distance, 0.22)
    pop(sphere(position, 0.17, mat, radar), 34 + i * 7, over=1.9)
    halo = ring(0.34, 0.025, mat, parent=radar)
    halo.location = position
    pop(halo, 37 + i * 7, over=1.7)
    link = bar((0, 0, 0.05), (position[0], position[1], 0.05), 0.016, material(f"l{i}", node_colors[i], 2.0, 0.55), radar)
    show(link, 38 + i * 7)

threat_mat = material("threat", RED, 9.0)
threat_at = (math.cos(3.95) * 4.0, math.sin(3.95) * 4.0, 0.3)
pop(sphere(threat_at, 0.27, threat_mat, radar), 80, over=2.4)
for frame in range(84, 150, 12):
    glow_key(threat_mat, frame, 14.0)
    glow_key(threat_mat, frame + 6, 2.0)
for n in range(3):
    wave = ring(1.0, 0.045, material(f"wave{n}", RED, 6.0), parent=radar)
    wave.location = threat_at
    start = 82 + n * 9
    show(wave, start, start + 34)
    key(wave, start, scale=(0.1, 0.1, 1))
    key(wave, start + 34, scale=(2.6, 2.6, 1))

# verso il finale il radar si attenua per lasciare leggibile il titolo
for mat, value, final in ((ring_cyan, 3.0, 1.1), (ring_green, 1.4, 0.45), (tick, 1.6, 0.6)):
    glow_key(mat, 110, value)
    glow_key(mat, 140, final)

# ------------------------------------------------------------------ titoli da cinema
FONT_DIR = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts")
SLAM_TITLE, SLAM_AUTHOR = 132, 202


def metal(name, size, stops, rim, side, sweeps):
    """Metallo lucido: bande di riflesso in verticale, smusso brillante, fianchi scuri, lama di luce che passa."""
    mat = material(name, (1, 1, 1), 1.0)
    nodes, links = mat.node_tree.nodes, mat.node_tree.links

    def math_node(operation, a=None, b=None):
        node = nodes.new("ShaderNodeMath")
        node.operation = operation
        for index, value in enumerate((a, b)):
            if isinstance(value, (int, float)):
                node.inputs[index].default_value = value
            elif value is not None:
                links.new(value, node.inputs[index])
        return node.outputs[0]

    def mix(factor, a, b, blend="MIX"):
        node = nodes.new("ShaderNodeMix")
        node.data_type, node.blend_type = "RGBA", blend
        for socket, value in ((node.inputs[0], factor), (node.inputs[6], a), (node.inputs[7], b)):
            if isinstance(value, (int, float)):
                socket.default_value = value
            elif isinstance(value, tuple):
                socket.default_value = (*value, 1)
            else:
                links.new(value, socket)
        return node.outputs[2]

    coords, geometry = nodes.new("ShaderNodeTexCoord"), nodes.new("ShaderNodeNewGeometry")
    local, world = nodes.new("ShaderNodeSeparateXYZ"), nodes.new("ShaderNodeSeparateXYZ")
    links.new(coords.outputs["Object"], local.inputs[0])
    links.new(geometry.outputs["Position"], world.inputs[0])
    height = math_node("ADD", math_node("DIVIDE", local.outputs["Y"], size * 0.72), 0.5)
    ramp = nodes.new("ShaderNodeValToRGB")
    links.new(height, ramp.inputs[0])
    elements = ramp.color_ramp.elements
    elements[0].position, elements[0].color = stops[0][0], (*stops[0][1], 1)
    elements[1].position, elements[1].color = stops[-1][0], (*stops[-1][1], 1)
    for position, color in stops[1:-1]:
        elements.new(position).color = (*color, 1)

    facing = nodes.new("ShaderNodeVectorMath")            # i titoli guardano verso -Y (verso lo spettatore)
    facing.operation = "DOT_PRODUCT"
    facing.inputs[1].default_value = (0, -1, 0)
    links.new(geometry.outputs["True Normal"], facing.inputs[0])
    front = math_node("GREATER_THAN", facing.outputs["Value"], 0.86)
    bevel = math_node("GREATER_THAN", facing.outputs["Value"], 0.2)
    color = mix(front, mix(bevel, side, rim), ramp.outputs[0])

    # lama di luce inclinata, animata da sinistra a destra
    position = nodes.new("ShaderNodeValue")
    for frame, x in sweeps:
        position.outputs[0].default_value = x
        position.outputs[0].keyframe_insert("default_value", frame=frame)
    slanted = math_node("SUBTRACT", world.outputs["X"], math_node("MULTIPLY", world.outputs["Z"], -0.55))
    distance = math_node("ABSOLUTE", math_node("SUBTRACT", slanted, position.outputs[0]))
    shine = math_node("POWER", math_node("MAXIMUM", math_node("SUBTRACT", 1.0, math_node("DIVIDE", distance, 0.9)), 0.0), 3.0)
    color = mix(math_node("MULTIPLY", shine, math_node("MAXIMUM", front, bevel)), color, (2.6, 2.6, 2.8), "ADD")
    links.new(color, nodes["Emission"].inputs["Color"])
    return mat


def text(body, size, z, mat, frame, font, spacing=1.0, extrude=0.3, slam=False, width=None):
    curve = bpy.data.curves.new(body, "FONT")
    curve.body, curve.size, curve.align_x, curve.align_y = body, size, "CENTER", "CENTER"
    curve.space_character, curve.extrude = spacing, extrude * size
    curve.bevel_depth, curve.bevel_resolution = 0.022 * size, 3
    for name in (font, "segoeuib.ttf"):
        path = os.path.join(FONT_DIR, name)
        if os.path.exists(path):
            curve.font = bpy.data.fonts.load(path)
            break
    curve.materials.append(mat)
    obj = bpy.data.objects.new(body, curve)
    scene.collection.objects.link(obj)
    obj.rotation_euler = (math.pi / 2, 0, 0)
    bpy.context.view_layer.update()
    fit = min(1.0, width / obj.dimensions.x) if width and obj.dimensions.x else 1.0
    show(obj, frame)

    def pose(when, y, scale, yaw=0.0, pitch=0.0, lift=0.0):
        key(obj, when, location=(0, y, z + lift), scale=(scale * fit,) * 3, rotation_euler=(math.pi / 2 + pitch, 0, yaw))

    if slam:                                    # piomba dallo spettatore, urta, rimbalza e resta a respirare
        pose(frame, -11, 2.6, -0.5, 0.35)
        pose(frame + 8, 0.45, 0.93, 0.04, -0.03)
        pose(frame + 13, -0.15, 1.04, 0.1)
        pose(frame + 22, 0, 1.0, 0.11)
    else:
        pose(frame, 1.6, 0.86, -0.2, -0.7, -0.35)
        pose(frame + 18, 0, 1.0, 0.05)
    pose(END, -0.25, 1.035, -0.07)
    return obj


ICE = [(0.0, (0.55, 0.8, 1.0)), (0.3, (0.06, 0.2, 0.5)), (0.47, (0.01, 0.04, 0.14)), (0.5, (1.0, 1.0, 1.0)), (0.72, (0.3, 0.6, 0.95)), (1.0, (1.0, 1.0, 1.0))]
EMERALD = [(0.0, (0.35, 1.0, 0.7)), (0.3, (0.0, 0.3, 0.16)), (0.47, (0.0, 0.07, 0.05)), (0.5, (0.85, 1.0, 0.92)), (0.72, (0.02, 0.75, 0.38)), (1.0, (0.6, 1.0, 0.82))]
GOLD = [(0.0, (1.0, 0.72, 0.22)), (0.3, (0.45, 0.2, 0.02)), (0.47, (0.14, 0.05, 0.0)), (0.5, (1.0, 0.96, 0.75)), (0.72, (0.95, 0.55, 0.08)), (1.0, (1.0, 0.9, 0.55))]
title_sweep = ((1, -14), (150, -14), (184, 14), (246, -14), (282, 14))
author_sweep = ((1, -14), (220, -14), (256, 14))
soft_sweep = ((1, -14), (240, -14), (270, 14))

# NetRADAR in acciaio e SOC in smeraldo: stesso testo, due materiali
ice = metal("ice", 1.55, ICE, (0.75, 0.92, 1.0), (0.008, 0.05, 0.13), title_sweep)
emerald = metal("emerald", 1.55, EMERALD, (0.6, 1.0, 0.8), (0.0, 0.09, 0.05), title_sweep)
title = text("NETRADAR  SOC", 1.55, 4.42, ice, SLAM_TITLE, "COPRGTB.TTF", 1.04, 0.3, slam=True, width=11.0)
title.data.materials.append(emerald)
for index in range(len(title.data.body) - 3, len(title.data.body)):
    title.data.body_format[index].material_index = 1

silver = metal("silver", 0.4, [(0.0, (0.45, 0.7, 1.0)), (1.0, (0.95, 0.98, 1.0))], (0.5, 0.75, 1.0), (0.01, 0.05, 0.12), soft_sweep)
text("REALIZZATO  DA", 0.4, 3.02, silver, 172, "COPRGTL.TTF", 1.5, 0.12)
gold = metal("gold", 1.12, GOLD, (1.0, 0.85, 0.45), (0.14, 0.055, 0.0), author_sweep)
text("ARMANDO GROSSI", 1.12, 1.98, gold, SLAM_AUTHOR, "COPRGTB.TTF", 1.04, 0.3, slam=True, width=10.6)
year = metal("year", 0.56, GOLD, (1.0, 0.85, 0.45), (0.12, 0.05, 0.0), author_sweep)
text("2026", 0.56, 0.98, year, 226, "COPRGTB.TTF", 1.9, 0.2)


def additive(name, color, strength):
    """Luce che si somma, sfumata verso i bordi dell'oggetto (bagliori e lame anamorfiche)."""
    mat = material(name, color, strength, 0.99)
    nodes, links = mat.node_tree.nodes, mat.node_tree.links
    coords, gradient = nodes.new("ShaderNodeTexCoord"), nodes.new("ShaderNodeTexGradient")
    gradient.gradient_type = "SPHERICAL"
    links.new(coords.outputs["Object"], gradient.inputs[0])
    power = nodes.new("ShaderNodeMath")
    power.operation = "MULTIPLY"
    links.new(gradient.outputs["Fac"], power.inputs[0])
    power.inputs[1].default_value = strength
    links.new(power.outputs[0], nodes["Emission"].inputs["Strength"])
    add, clear = nodes.new("ShaderNodeAddShader"), nodes.new("ShaderNodeBsdfTransparent")
    links.new(clear.outputs[0], add.inputs[0])
    links.new(nodes["Emission"].outputs[0], add.inputs[1])
    links.new(add.outputs[0], nodes["Material Output"].inputs[0])
    return mat


def flare(name, z, frame, color, width, height):
    obj = mesh(name, [(-1, 0, -1), (1, 0, -1), (1, 0, 1), (-1, 0, 1)], [(0, 1, 2, 3)], additive(name, color, 2.6))
    obj.location = (0, -0.9, z)
    show(obj, frame, frame + 30)
    key(obj, frame, scale=(width * 0.2, 1, height * 2.5))
    key(obj, frame + 4, scale=(width, 1, height))
    key(obj, frame + 30, scale=(width * 1.6, 1, 0.001))


flare("lama1", 4.42, SLAM_TITLE + 7, (0.25, 0.6, 1.0), 9.0, 0.22)
flare("cuore1", 4.42, SLAM_TITLE + 7, (0.5, 0.8, 1.0), 2.4, 0.55)
flare("lama2", 1.98, SLAM_AUTHOR + 7, (1.0, 0.55, 0.12), 9.0, 0.2)
flare("cuore2", 1.98, SLAM_AUTHOR + 7, (1.0, 0.7, 0.3), 2.2, 0.5)


def sparks(frame, z, color, count, spread):
    mat = material(f"sparks{frame}", color, 9.0)
    for _ in range(count):
        spark = mesh("spark", [(-0.11, 0, -0.012), (0.11, 0, -0.012), (0.11, 0, 0.012), (-0.11, 0, 0.012)], [(0, 1, 2, 3)], mat)
        start = Vector((random.uniform(-spread, spread), -0.4, z + random.uniform(-0.4, 0.4)))
        speed = Vector((random.gauss(0, 3.2) + start.x * 0.35, random.uniform(-3.5, 1.0), random.gauss(0.6, 2.2)))
        life = random.randint(18, 46)
        show(spark, frame, frame + life)
        for step in range(5):
            t = step / 4 * life / FPS
            velocity = speed * math.exp(-1.6 * t) + Vector((0, 0, -5.0 * t))
            where = start + speed * (1 - math.exp(-1.6 * t)) / 1.6 + Vector((0, 0, -2.5 * t * t))
            key(spark, frame + round(step / 4 * life), location=where,
                rotation_euler=(0, -math.atan2(velocity.z, velocity.x), 0), scale=(max(0.02, 1 - step / 4),) * 3)


sparks(SLAM_TITLE + 8, 4.3, (0.3, 0.75, 1.0), 170, 5.0)
sparks(SLAM_AUTHOR + 8, 1.75, (1.0, 0.55, 0.08), 170, 4.6)

# onde d'urto
for n, (start, z, color) in enumerate(((SLAM_TITLE + 8, 4.42, CYAN), (SLAM_AUTHOR + 8, 1.98, AMBER))):
    burst = ring(1.0, 0.035, material(f"burst{n}", color, 5.0, 0.7))
    burst.rotation_euler = (math.pi / 2, 0, 0)
    burst.location = (0, 0.6, z)
    show(burst, start, start + 22)
    key(burst, start, scale=(0.3, 0.3, 0.3))
    key(burst, start + 22, scale=(12, 12, 12))

# ------------------------------------------------------------------ camera: percorso morbido, scosse negli urti
camera_data = bpy.data.cameras.new("cam")
camera_data.lens = 38
camera = bpy.data.objects.new("cam", camera_data)
scene.collection.objects.link(camera)
scene.camera = camera
target = empty("target")
track = camera.constraints.new("TRACK_TO")
track.target, track.track_axis, track.up_axis = target, "TRACK_NEGATIVE_Z", "UP_Y"
PATH = ((1, (0, -2, 40), (0, 0, 0)), (54, (9, -13, 12), (0, 0, 0)), (100, (-6, -11, 4.6), (0, -0.5, 0.6)),
        (132, (-4.0, -15.6, 2.3), (0, 0, 2.6)), (190, (-1.6, -15.0, 2.7), (0, 0, 2.6)), (250, (2.6, -15.4, 2.6), (0, 0, 2.55)),
        (END, (0.4, -14.6, 2.8), (0, 0, 2.55)))


def along(frame, column):
    points = [(p[0], Vector(p[column])) for p in PATH]
    for i in range(len(points) - 1):
        (f0, v0), (f1, v1) = points[i], points[i + 1]
        if f0 <= frame <= f1:
            t = (frame - f0) / (f1 - f0)
            before, after = points[max(0, i - 1)], points[min(len(points) - 1, i + 2)]
            m0 = (v1 - before[1]) / (f1 - before[0]) * (f1 - f0)
            m1 = (after[1] - v0) / (after[0] - f0) * (f1 - f0)
            t2, t3 = t * t, t * t * t
            return v0 * (2 * t3 - 3 * t2 + 1) + m0 * (t3 - 2 * t2 + t) + v1 * (-2 * t3 + 3 * t2) + m1 * (t3 - t2)
    return points[-1][1]


for frame in range(1, END + 1):
    shake = Vector((0, 0, 0))
    for hit in (SLAM_TITLE + 8, SLAM_AUTHOR + 8):
        if 0 <= frame - hit < 16:
            shake += Vector((random.uniform(-1, 1), 0, random.uniform(-1, 1))) * 0.22 * (1 - (frame - hit) / 16) ** 2
    key(camera, frame, location=along(frame, 1) + shake)
    key(target, frame, location=along(frame, 2) + shake * 0.6)

# bande nere da film (2.39:1) e dissolvenze dal nero, solidali con la camera
black = material("bande", (0, 0, 0), 0.0)
for side in (1, -1):
    bar_mesh = mesh("banda", [(-1, side * 0.1985, -1), (1, side * 0.1985, -1), (1, side * 0.6, -1), (-1, side * 0.6, -1)], [(0, 1, 2, 3)], black, camera)
fade = material("dissolvenza", (0, 0, 0), 0.0, 0.5)
mesh("velo", [(-1, -0.6, -0.95), (1, -0.6, -0.95), (1, 0.6, -0.95), (-1, 0.6, -0.95)], [(0, 1, 2, 3)], fade, camera)
amount = next(n for n in fade.node_tree.nodes if n.type == "MIX_SHADER").inputs[0]
for frame, value in ((1, 1.0), (26, 0.0), (END - 16, 0.0), (END, 1.0)):
    amount.default_value = value
    amount.keyframe_insert("default_value", frame=frame)

# ------------------------------------------------------------------ resa
for engine in ("BLENDER_EEVEE", "BLENDER_EEVEE_NEXT"):
    try:
        scene.render.engine = engine
        break
    except TypeError:
        continue
scene.view_settings.view_transform = "Standard"
scene.render.use_motion_blur = True
scene.render.motion_blur_shutter = 0.4
try:
    scene.eevee.taa_render_samples = 24
except AttributeError:
    pass

try:                                        # alone luminoso (compositore di Blender 5)
    tree = bpy.data.node_groups.new("glow", "CompositorNodeTree")
    scene.compositing_node_group = tree
    tree.interface.new_socket("Image", in_out="OUTPUT", socket_type="NodeSocketColor")
    layers, glare, out = tree.nodes.new("CompositorNodeRLayers"), tree.nodes.new("CompositorNodeGlare"), tree.nodes.new("NodeGroupOutput")
    for name, value in (("Type", "Bloom"), ("Threshold", 0.8), ("Strength", 0.5), ("Size", 0.6)):
        try:
            glare.inputs[name].default_value = value
        except (KeyError, TypeError) as exc:
            print("GLARE", name, exc)
    tree.links.new(layers.outputs["Image"], glare.inputs["Image"])
    tree.links.new(glare.outputs["Image"], out.inputs[0])
except Exception as exc:  # senza compositore l'intro resta valida, solo senza alone
    print("COMPOSITORE NON DISPONIBILE:", exc)

if STILLS:
    os.makedirs(OUTPUT, exist_ok=True)
    scene.render.image_settings.file_format = "PNG"
    for frame in STILLS:
        scene.frame_set(frame)
        scene.render.filepath = os.path.join(OUTPUT, f"f{frame:03}.png")
        bpy.ops.render.render(write_still=True)
else:
    settings = scene.render.image_settings
    if hasattr(settings, "media_type"):
        settings.media_type = "VIDEO"
    settings.file_format = "FFMPEG"
    ffmpeg = scene.render.ffmpeg
    ffmpeg.format, ffmpeg.codec, ffmpeg.constant_rate_factor, ffmpeg.ffmpeg_preset = "MPEG4", "H264", "MEDIUM", "BEST"
    ffmpeg.audio_codec = "NONE"
    scene.render.filepath = OUTPUT
    bpy.ops.render.render(animation=True)
print("FATTO")
