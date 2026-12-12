use crate::*;
use std::{io::Write, path::PathBuf, sync::atomic::Ordering::Relaxed};
const BG: Color32 = Color32::from_rgb(14, 18, 23);
const PANEL: Color32 = Color32::from_rgb(21, 26, 33);
const BORDER: Color32 = Color32::from_rgb(48, 59, 71);
const DIM: Color32 = Color32::from_rgb(160, 175, 192);
const WHITE: Color32 = Color32::from_rgb(236, 241, 247);
const CYAN: Color32 = Color32::from_rgb(66, 221, 244);
const GREEN: Color32 = Color32::from_rgb(91, 229, 155);
const BLUE: Color32 = Color32::from_rgb(32, 57, 81);
const RED: Color32 = Color32::from_rgb(255, 135, 112);
const TYPES: [&str; 7] = [
    "All", "Firewall", "Network", "DNS", "Files", "Registry", "Process",
];
fn color(k: &str) -> Color32 {
    match k {
        "Firewall" => RED,
        "Registry" => Color32::from_rgb(215, 149, 255),
        "Files" => Color32::from_rgb(255, 195, 83),
        "Process" => GREEN,
        _ => CYAN,
    }
}
fn text(p: &Painter, at: Pos2, s: &str, size: f32, c: Color32, w: f32) {
    let mut job = egui::text::LayoutJob::simple_singleline(
        s.replace(['\r', '\n'], " "),
        FontId::proportional(size),
        c,
    );
    job.wrap = egui::text::TextWrapping::truncate_at_width(w.max(1.));
    let g = p.layout_job(job);
    p.galley(at - vec2(0., g.size().y / 2.), g, c);
}
fn card(p: &Painter, r: Rect, line: Color32, fill: Color32) {
    p.rect(r, 8., fill, Stroke::new(1.0_f32, line), StrokeKind::Inside);
}
fn directory() -> PathBuf {
    PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default()).join("TraceDesk")
}
fn save(data: &[&Entry]) -> std::io::Result<PathBuf> {
    let dir = directory();
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!(
        "Trace-{}.jsonl",
        Local::now().format("%Y%m%d-%H%M%S-%3f")
    ));
    let mut file = std::io::BufWriter::new(std::fs::File::create_new(&path)?);
    for e in data {
        serde_json::to_writer(&mut file, e)?;
        file.write_all(b"\n")?;
    }
    file.flush()?;
    Ok(path)
}

fn load_log(path: &std::path::Path) -> std::io::Result<Vec<Entry>> {
    use std::io::BufRead;
    let file = std::fs::File::open(path)?;
    if file.metadata()?.len() > 128 * 1024 * 1024 {
        return Err(std::io::Error::other("File exceeds 128 MB"));
    }
    let mut events = Vec::new();
    for line in std::io::BufReader::new(file).lines() {
        let e: Entry = serde_json::from_str(&line?)?;
        if !(0..=253402300799999).contains(&e.time) || events.len() >= 100000 {
            return Err(std::io::Error::other(
                "Invalid timestamp or over 100,000 events",
            ));
        }
        events.push(e);
    }
    if events.is_empty() {
        return Err(std::io::Error::other("Empty event log"));
    }
    events.sort_by_key(|e| e.time);
    Ok(events)
}
pub struct Desk {
    inspector: requests::Inspector,
    last_flow: std::time::Instant,
    cursor: usize,
    replay: bool,

    rx: Receiver<Msg>,
    fast: Receiver<Entry>,
    _trace: Option<ferrisetw::UserTrace>,
    tray: native::Tray,
    status: [String; 3],
    names: Processes,
    icons: HashMap<String, Option<TextureHandle>>,
    rows: VecDeque<Entry>,
    fire: VecDeque<Entry>,
    frozen: Option<Vec<Entry>>,
    pid: u32,
    selected: String,
    filter: usize,
    rules: bool,
    query: String,
    search: String,
    details: Option<Entry>,
    alerts: bool,
    last: Option<Entry>,
    message: String,
    span: i64,
}
impl Desk {
    pub fn new(cc: &eframe::CreationContext) -> Self {
        let mut fonts = FontDefinitions::default();
        if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
            fonts
                .font_data
                .insert("Segoe".into(), FontData::from_owned(bytes).into());
            fonts
                .families
                .get_mut(&FontFamily::Proportional)
                .unwrap()
                .insert(0, "Segoe".into());
            cc.egui_ctx.set_fonts(fonts);
        }
        let mut v = Visuals::dark();
        v.panel_fill = BG;
        v.window_fill = PANEL;
        v.extreme_bg_color = BG;
        v.override_text_color = Some(WHITE);
        v.widgets.inactive.bg_fill = PANEL;
        v.widgets.inactive.weak_bg_fill = PANEL;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
        v.selection.bg_fill = BLUE;
        cc.egui_ctx.set_visuals(v);
        cc.egui_ctx.style_mut(|s| {
            s.spacing.button_padding = vec2(10., 6.);
            s.spacing.interact_size.y = 28.;
            s.text_styles
                .insert(TextStyle::Body, FontId::proportional(15.));
            s.text_styles
                .insert(TextStyle::Button, FontId::proportional(14.));
        });
        let (tx, rx) = mpsc::channel();
        let other = tx.clone();
        let tray = native::Tray::new(cc);
        let hwnd = tray.window();
        thread::spawn(move || firewall::listen(other, hwnd));
        thread::spawn(move || native::watch(tx));
        let (sender, fast) = mpsc::sync_channel(8000);
        let trace = tracing::start(sender);
        let status = match &trace {
            Ok(_) => "ETW active".into(),
            Err(err) => {
                if native::elevated() {
                    format!("ETW unavailable: {err}")
                } else {
                    "Basic mode • Run as administrator for DNS, files and registry".into()
                }
            }
        };
        Self {
            inspector: Default::default(),
            last_flow: std::time::Instant::now(),
            rx,
            fast,
            _trace: trace.ok(),
            tray,
            status: ["Firewall starting".into(), "Sampling".into(), status],
            names: HashMap::new(),
            icons: HashMap::new(),
            rows: VecDeque::new(),
            fire: VecDeque::new(),
            frozen: None,
            cursor: 0,
            replay: false,
            pid: 0,
            selected: "All processes".into(),
            filter: 1,
            rules: false,
            search: String::new(),
            query: String::new(),
            details: None,
            alerts: true,
            last: None,
            message: String::new(),
            span: 0,
        }
    }
    fn replay_file(&mut self, path: &std::path::Path) {
        match load_log(path) {
            Ok(events) => {
                self.select(0, "All processes".into());
                self.span = 0;
                self.cursor = events.len();
                self.frozen = Some(events);
                self.replay = true;
                self.message = "Reviewing saved events".into();
            }
            Err(err) => self.message = format!("Cannot load log: {err}"),
        }
    }
    fn ingest(&mut self, mut e: Entry) {
        if e.app.is_empty() {
            e.app = self
                .names
                .get(&e.pid)
                .map(|x| x.0.clone())
                .unwrap_or_else(|| format!("PID {}", e.pid));
        }
        if e.kind == "Firewall" {
            if e.alert {
                self.last = Some(e.clone());
            }
            self.fire.push_front(e);
            self.fire.truncate(2000);
        } else {
            self.rows.push_front(e);
            self.rows.truncate(20000);
        }
    }
    fn select(&mut self, pid: u32, name: String) {
        self.pid = pid;
        self.selected = name;
        self.filter = 0;
        self.rules = false;
        self.query.clear();
        tracing::SELECTED.store(pid, Relaxed);
    }
    fn top(&mut self, ctx: &Context) {
        TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.set_height(46.);
                let (r, _) = ui.allocate_exact_size(vec2(39., 30.), Sense::hover());
                let pts = [
                    (0., 15.),
                    (8., 15.),
                    (12., 4.),
                    (18., 28.),
                    (24., 9.),
                    (28., 15.),
                    (37., 15.),
                ];
                ui.painter().add(Shape::line(
                    pts.into_iter().map(|(x, y)| r.min + vec2(x, y)).collect(),
                    Stroke::new(2.6_f32, CYAN),
                ));
                ui.label(RichText::new("Trace").strong().size(25.));
                ui.add_space(14.);
                let live = self.status[0] == "Firewall live";
                if ui
                    .selectable_label(
                        self.filter == 1,
                        RichText::new(format!("•  {}", self.status[0])).color(if live {
                            GREEN
                        } else {
                            RED
                        }),
                    )
                    .on_hover_text("View system-wide firewall events")
                    .clicked()
                {
                    self.select(0, "All processes".into());
                    self.filter = 1;
                    self.span = 0;
                    self.frozen = None;
                    self.replay = false;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .button("Export")
                        .on_hover_text("Save filtered events as JSON Lines")
                        .clicked()
                    {
                        self.message = "export".into();
                    }
                    if ui
                        .button(if self.frozen.is_none() {
                            "Pause view"
                        } else {
                            "Resume"
                        })
                        .on_hover_text("Capture and alerts continue while paused")
                        .clicked()
                    {
                        self.replay = false;
                        self.message.clear();
                        self.frozen = if self.frozen.is_none() {
                            Some(self.fire.iter().chain(&self.rows).cloned().collect())
                        } else {
                            None
                        };
                    }
                    if ui
                        .button("Replay")
                        .on_hover_text("Select a Trace JSONL export")
                        .clicked()
                        && let Some(path) = native::choose_log(self.tray.window(), &directory())
                    {
                        self.replay_file(&path);
                    }
                    if ui
                        .button(RichText::new("Requests").color(CYAN))
                        .on_hover_text(
                            "Inspect HTTP requests and responses from HAR or a live HTTP log",
                        )
                        .clicked()
                    {
                        self.inspector.open = true;
                    }
                    if ui.button("Test alert").clicked() {
                        self.message = if self.tray.alert(
                            "Trace • Test alert",
                            "Firewall notifications are enabled for this test.",
                        ) {
                            "Test sent to Windows"
                        } else {
                            "Windows notification unavailable"
                        }
                        .into();
                    }
                    if ui.checkbox(&mut self.alerts, "Firewall alerts").changed() {
                        firewall::ALERTS.store(self.alerts, Relaxed);
                    }
                });
            });
            if let Some(e) = self.last.clone() {
                ui.horizontal(|ui| {
                    if ui.button("Dismiss").clicked() {
                        self.last = None
                    }
                    if ui
                        .link(
                            RichText::new(format!(
                                "{}    {}    {}    {}",
                                e.stamp(false),
                                e.op,
                                e.app,
                                e.target
                            ))
                            .color(RED),
                        )
                        .clicked()
                    {
                        self.details = Some(e);
                    }
                });
            }
        });
        TopBottomPanel::bottom("status").show(ctx,|ui|{
 ui.horizontal(|ui|{
 ui.set_height(27.);
 ui.colored_label(DIM,&self.status[1]);ui.separator();
 ui.colored_label(if self._trace.is_some(){GREEN}else{DIM},&self.status[2]).on_hover_text("File and registry events follow the selected PID. Network and DNS events cover all processes.");
 let drops=tracing::DROPPED.load(Relaxed);
 if drops>0{ui.colored_label(RED,format!("{drops} ETW events dropped"));}
 ui.with_layout(Layout::right_to_left(Align::Center),|ui|{
 if ui.small_button("Open exports").clicked() && let Err(error)=native::open_folder(&directory()){self.message=error.to_string();}
 if !self.message.is_empty() && self.message!="export" && ui.link(&self.message).clicked(){self.message.clear();}
 });
 });
 });
    }
    fn sidebar(&mut self, ctx: &Context) {
        SidePanel::left("processes")
            .resizable(true)
            .default_width(291.)
            .width_range(230.0..=395.)
            .show(ctx, |ui| {
                ui.add_space(10.);
                ui.label(RichText::new("Processes").size(21.).strong());
                ui.add_space(8.);
                ui.add(
                    TextEdit::singleline(&mut self.search)
                        .hint_text("Search process or PID...")
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(6.);
                if ui
                    .add_sized(
                        [ui.available_width(), 32.],
                        Button::new(format!("All processes    ({})", self.names.len()))
                            .selected(self.pid == 0),
                    )
                    .clicked()
                {
                    self.select(0, "All processes".into());
                }
                ui.add_space(4.);
                let q = self.search.to_lowercase();
                let mut list: Vec<_> = self
                    .names
                    .iter()
                    .filter(|(pid, (n, _))| {
                        q.is_empty()
                            || n.to_lowercase().contains(&q)
                            || pid.to_string().contains(&q)
                    })
                    .map(|(&pid, (n, _))| (pid, n.clone()))
                    .collect();
                let now = Local::now().timestamp_millis();
                let mut counts: HashMap<u32, [u32; 24]> = HashMap::new();
                for e in &self.rows {
                    let age = (now - e.time).max(0) / 1000;
                    if age < 24 {
                        counts.entry(e.pid).or_default()[23 - age as usize] += 1;
                    }
                }
                list.sort_by_cached_key(|(pid, n)| {
                    (!counts.contains_key(pid), n.to_lowercase(), *pid)
                });
                ui.spacing_mut().item_spacing.y = 0.;
                ScrollArea::vertical()
                    .id_salt("apps")
                    .auto_shrink([false, false])
                    .show_rows(ui, 52., list.len(), |ui, range| {
                        for i in range {
                            let (pid, n) = &list[i];
                            let (r, response) = ui.allocate_exact_size(
                                vec2(ui.available_width(), 52.),
                                Sense::click(),
                            );
                            if response.clicked() {
                                self.select(*pid, n.clone());
                            }
                            let p = ui.painter();
                            let y = r.center().y;
                            let x = r.left();
                            if self.pid == *pid {
                                p.rect_filled(r, 4., BLUE);
                                p.rect_filled(Rect::from_min_size(r.min, vec2(3., 52.)), 2., CYAN);
                            } else if response.hovered() {
                                p.rect_filled(r, 3., PANEL);
                            }
                            p.hline(r.x_range(), r.bottom(), Stroke::new(0.6_f32, BORDER));
                            let tex = self.icons.entry(n.clone()).or_insert_with(|| {
                                native::icon(*pid)
                                    .map(|img| ctx.load_texture(n, img, TextureOptions::LINEAR))
                            });
                            if let Some(t) = tex {
                                p.image(
                                    t.id(),
                                    Rect::from_center_size(pos2(x + 24., y), Vec2::splat(28.)),
                                    Rect::from_min_max(Pos2::ZERO, pos2(1., 1.)),
                                    WHITE,
                                );
                            } else {
                                p.circle_filled(pos2(x + 24., y), 13., BORDER);
                                p.text(
                                    pos2(x + 24., y),
                                    Align2::CENTER_CENTER,
                                    n.chars().next().unwrap_or('?'),
                                    FontId::proportional(15.),
                                    DIM,
                                );
                            }
                            text(p, pos2(x + 47., y - 9.), n, 15., WHITE, r.width() - 119.);
                            text(
                                p,
                                pos2(x + 47., y + 10.),
                                &format!("PID {pid}"),
                                12.,
                                DIM,
                                120.,
                            );
                            let values = counts.get(pid).copied().unwrap_or_default();
                            let max = (*values.iter().max().unwrap()).max(2) as f32;
                            let points = values
                                .iter()
                                .enumerate()
                                .map(|(j, &v)| {
                                    pos2(
                                        r.right() - 65. + j as f32 * 2.55,
                                        y + 7. - 17. * v as f32 / max,
                                    )
                                })
                                .collect();
                            p.add(Shape::line(
                                points,
                                Stroke::new(
                                    1.3_f32,
                                    if counts.contains_key(pid) {
                                        CYAN
                                    } else {
                                        BORDER
                                    },
                                ),
                            ));
                            response.on_hover_text(format!(
                                "{n} • PID {pid}\nEvents per second over the last 24 seconds"
                            ));
                        }
                    });
            });
    }
}
fn graph(
    ui: &mut Ui,
    data: &[&Entry],
    name: &str,
    pid: u32,
    tex: Option<TextureId>,
    paused: bool,
) -> Option<Entry> {
    let mut clicked = None;
    let (r, _) = ui.allocate_exact_size(
        vec2(
            ui.available_width(),
            (ui.available_height() * 0.53).max(248.),
        ),
        Sense::hover(),
    );
    let p = ui.painter_at(r);
    card(&p, r, BORDER, Color32::from_rgb(15, 20, 26));
    for i in 1..(r.width() / 22.) as i32 {
        for j in 1..(r.height() / 22.) as i32 {
            p.circle_filled(r.min + vec2(i as f32 * 22., j as f32 * 22.), 0.85, BORDER);
        }
    }
    let mut seen = HashSet::new();
    let nodes: Vec<_> = data
        .iter()
        .copied()
        .filter(|e| seen.insert((&e.app, &e.target)))
        .take((r.height() / 58.).clamp(3., 5.) as usize)
        .collect();
    let w = r.width();
    let source = Rect::from_center_size(
        pos2(r.left() + w * 0.155, r.center().y),
        vec2(w * 0.26, 85.),
    );
    card(&p, source, CYAN, Color32::from_rgb(20, 37, 51));
    let center = source.left_center() + vec2(29., 0.);
    if let Some(id) = tex {
        p.image(
            id,
            Rect::from_center_size(center, Vec2::splat(34.)),
            Rect::from_min_max(Pos2::ZERO, pos2(1., 1.)),
            WHITE,
        );
    } else {
        for x in [-1., 1.] {
            for y in [-1., 1.] {
                p.rect_filled(
                    Rect::from_center_size(center + vec2(x * 8., y * 8.), Vec2::splat(14.)),
                    1.,
                    CYAN,
                );
            }
        }
    }
    text(
        &p,
        source.left_center() + vec2(55., -11.),
        name,
        17.,
        WHITE,
        source.width() - 60.,
    );
    let sub = if pid == 0 {
        "Windows".into()
    } else {
        format!("PID {pid}")
    };
    text(
        &p,
        source.left_center() + vec2(55., 12.),
        &sub,
        14.,
        DIM,
        source.width() - 58.,
    );
    if nodes.is_empty() {
        text(
            &p,
            r.center() - vec2(80., 0.),
            "No matching activity yet",
            16.,
            DIM,
            300.,
        );
    }
    let step = (r.height() - 12.) / nodes.len().max(1) as f32;
    for (i, e) in nodes.iter().enumerate() {
        let c = color(&e.kind);
        let y = r.top() + 6. + step * (0.5 + i as f32);
        let node = Rect::from_center_size(
            pos2(r.right() - w * 0.226, y),
            vec2(w * 0.415, (step - 7.).min(62.)),
        );
        let a = source.right_center();
        let b = node.left_center();
        let dx = (b.x - a.x) * 0.5;
        let curve = epaint::CubicBezierShape::from_points_stroke(
            [a, a + vec2(dx, 0.), b - vec2(dx, 0.), b],
            false,
            Color32::TRANSPARENT,
            Stroke::new(1.65_f32, c),
        );
        let middle = curve.sample(0.5);
        let t = if paused {
            0.82
        } else {
            ui.input(|i| i.time as f32 / 3. + y * 0.01).fract()
        };
        let dot = curve.sample(t);
        p.add(curve);
        p.circle_filled(dot, 6., c.gamma_multiply(0.25));
        p.circle_filled(dot, 3., WHITE);
        p.add(Shape::convex_polygon(
            vec![b, b - vec2(10., 6.), b - vec2(10., -6.)],
            c,
            Stroke::NONE,
        ));
        let op = p.layout_no_wrap(e.op.clone(), FontId::proportional(13.), c);
        let label = Rect::from_center_size(middle, op.size() + vec2(16., 7.));
        card(&p, label, c, BG);
        p.galley(label.min + vec2(8., 3.5), op, c);
        let hit = ui.interact(node, ui.id().with(("node", i)), Sense::click());
        card(&p, node, if hit.hovered() { c } else { BORDER }, PANEL);
        let icon = node.left_center() + vec2(24., 0.);
        let stroke = Stroke::new(1.55_f32, c);
        match e.kind.as_str() {
            "Network" | "DNS" => {
                p.circle_stroke(icon, 10., stroke);
                p.add(epaint::EllipseShape::stroke(icon, vec2(5., 10.), stroke));
                p.line_segment([icon - vec2(10., 0.), icon + vec2(10., 0.)], stroke);
            }
            "Firewall" => {
                p.add(Shape::closed_line(
                    vec![
                        icon + vec2(-9., -7.),
                        icon - vec2(0., 11.),
                        icon + vec2(9., -7.),
                        icon + vec2(8., 4.),
                        icon + vec2(0., 11.),
                        icon + vec2(-8., 4.),
                    ],
                    stroke,
                ));
            }
            _ => {
                p.rect_stroke(
                    Rect::from_center_size(icon, vec2(16., 20.)),
                    2.,
                    stroke,
                    StrokeKind::Middle,
                );
                p.line_segment([icon - vec2(4., 0.), icon + vec2(4., 0.)], stroke);
            }
        }
        text(
            &p,
            icon + vec2(21., -9.),
            &e.target,
            15.,
            WHITE,
            node.width() - 53.,
        );
        text(
            &p,
            icon + vec2(21., 10.),
            &format!("{}   •   {}   •   {}", e.kind, e.app, e.stamp(false)),
            12.5,
            DIM,
            node.width() - 53.,
        );
        if hit.on_hover_text(&e.target).clicked() {
            clicked = Some((*e).clone());
        }
    }
    clicked
}
fn table(ui: &mut Ui, events: &[&Entry]) -> Option<Entry> {
    let mut click = None;
    let (head, _) = ui.allocate_exact_size(vec2(ui.available_width(), 28.), Sense::hover());
    ui.painter().rect_filled(head, 3., PANEL);
    let w = head.width();
    let cols = [8., 119., w * 0.30, w * 0.46, w - 97., w];
    for (i, title) in [
        "Time",
        "Process",
        "Operation",
        "Path / Destination",
        "Result",
    ]
    .iter()
    .enumerate()
    {
        text(
            ui.painter(),
            head.left_center() + vec2(cols[i], 0.),
            title,
            13.,
            DIM,
            cols[i + 1] - cols[i],
        );
    }
    ui.spacing_mut().item_spacing.y = 0.;
    ScrollArea::vertical()
        .id_salt("log")
        .auto_shrink([false, false])
        .show_rows(ui, 31., events.len(), |ui, range| {
            for i in range {
                let e = events[i];
                let (r, hit) =
                    ui.allocate_exact_size(vec2(ui.available_width(), 31.), Sense::click());
                let p = ui.painter();
                let at = r.left_center();
                let c = color(&e.kind);
                if hit.hovered() {
                    p.rect_filled(r, 2., BLUE);
                } else if i % 2 == 0 {
                    p.rect_filled(r, 0., Color32::from_rgb(17, 22, 28));
                }
                p.text(
                    at + vec2(8., 0.),
                    Align2::LEFT_CENTER,
                    e.stamp(false),
                    FontId::monospace(12.5),
                    WHITE,
                );
                text(
                    p,
                    at + vec2(cols[1], 0.),
                    &e.app,
                    13.5,
                    WHITE,
                    cols[2] - cols[1] - 6.,
                );
                p.circle_filled(at + vec2(cols[2] + 3., 0.), 3.5, c);
                text(
                    p,
                    at + vec2(cols[2] + 13., 0.),
                    &e.op,
                    13.5,
                    c,
                    cols[3] - cols[2] - 16.,
                );
                text(
                    p,
                    at + vec2(cols[3], 0.),
                    &e.target,
                    13.5,
                    WHITE,
                    cols[4] - cols[3] - 10.,
                );
                text(
                    p,
                    at + vec2(cols[4], 0.),
                    &e.result,
                    13.,
                    match e.result.as_str() {
                        "Success" => GREEN,
                        "Recorded" | "Observed" => DIM,
                        _ => RED,
                    },
                    88.,
                );
                if hit.on_hover_text(&e.target).clicked() {
                    click = Some(e.clone());
                }
            }
        });
    click
}
impl eframe::App for Desk {
    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_millis(if ctx.input(|i| i.focused) {
            45
        } else {
            220
        }));
        for _ in 0..3000 {
            match self.rx.try_recv() {
                Ok(Msg::Snapshot(n)) => {
                    self.names = n;
                }
                Ok(Msg::Warning(s)) => self.message = s,
                Ok(Msg::Status(i, s)) => self.status[i] = s,
                Ok(Msg::Event(e)) => self.ingest(e),
                Err(_) => break,
            }
        }
        for _ in 0..2000 {
            if let Ok(e) = self.fast.try_recv() {
                self.ingest(e)
            } else {
                break;
            }
        }
        if let Some(path) = ctx.input(|i| i.raw.dropped_files.first().and_then(|f| f.path.clone()))
        {
            self.replay_file(&path);
        }
        if self.last_flow.elapsed() >= Duration::from_secs(1) {
            for event in tracing::drain() {
                self.ingest(event);
            }
            self.last_flow = std::time::Instant::now();
        }
        self.top(ctx);
        self.sidebar(ctx);
        CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Activity map").strong().size(21.));
                if self.frozen.is_some() {
                    ui.colored_label(RED, if self.replay { "Replay" } else { "Paused view" });
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ComboBox::from_id_salt("span")
                        .selected_text(match self.span {
                            30 => "Last 30 seconds",
                            300 => "Last 5 minutes",
                            _ => "Retained events",
                        })
                        .show_ui(ui, |ui| {
                            for (n, s) in [
                                (0, "Retained events"),
                                (30, "Last 30 seconds"),
                                (300, "Last 5 minutes"),
                            ] {
                                ui.selectable_value(&mut self.span, n, s);
                            }
                        });
                    if self.filter == 1 {
                        ui.checkbox(&mut self.rules, "Rules only");
                    }
                    ui.add(
                        TextEdit::singleline(&mut self.query)
                            .desired_width(200.)
                            .hint_text("Filter path, app, rule..."),
                    );
                });
            });
            ui.add_space(6.);
            let q = self.query.to_lowercase();
            if self.replay
                && let Some(events) = &self.frozen
            {
                ui.horizontal(|ui| {
                    ui.label(events[self.cursor - 1].stamp(true));
                    ui.spacing_mut().slider_width = (ui.available_width() - 140.).max(150.);
                    ui.add(Slider::new(&mut self.cursor, 1..=events.len()).text("events"));
                });
            }
            let mut rows: Vec<_> = match &self.frozen {
                Some(v) if self.replay => v[..self.cursor].iter().collect(),
                Some(v) => v.iter().collect(),
                None => self.fire.iter().chain(&self.rows).collect(),
            };
            let now = if self.frozen.is_some() {
                rows.iter().map(|e| e.time).max().unwrap_or_default()
            } else {
                Local::now().timestamp_millis()
            };
            rows.retain(|e| {
                (self.pid == 0
                    || (e.pid == self.pid && e.app == self.selected)
                    || (e.kind == "Firewall" && e.app.eq_ignore_ascii_case(&self.selected)))
                    && (self.filter == 0 || e.kind == TYPES[self.filter])
                    && (self.filter != 1 || !self.rules || e.op.to_lowercase().contains("rule"))
                    && (self.span == 0 || now - e.time <= self.span * 1000)
                    && (q.is_empty()
                        || [&e.app, &e.target, &e.op, &e.detail]
                            .iter()
                            .any(|s| s.to_lowercase().contains(&q)))
            });
            rows.sort_by_key(|e| std::cmp::Reverse(e.time));
            if self.message == "export" {
                self.message = match save(&rows) {
                    Ok(_) => format!("Saved {} events", rows.len()),
                    Err(e) => e.to_string(),
                };
            }
            let icon = self
                .icons
                .get(&self.selected)
                .and_then(|t| t.as_ref())
                .map(|t| t.id());
            if let Some(e) = graph(
                ui,
                &rows,
                &self.selected,
                self.pid,
                icon,
                self.frozen.is_some(),
            ) {
                self.details = Some(e);
            }
            ui.add_space(6.);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Event log").size(19.).strong());
                ui.colored_label(DIM, rows.len().to_string());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    for (index, k) in TYPES.iter().enumerate().rev() {
                        ui.selectable_value(
                            &mut self.filter,
                            index,
                            RichText::new(*k).color(if index == 0 { WHITE } else { color(k) }),
                        );
                    }
                });
            });
            ui.add_space(4.);
            if let Some(e) = table(ui, &rows) {
                self.details = Some(e);
            }
        });
        self.inspector.show(ctx, self.tray.window());
        if let Some(e) = self.details.clone() {
            let mut open = true;
            Window::new("Event details")
                .open(&mut open)
                .default_width(620.)
                .max_height(540.)
                .show(ctx, |ui| {
                    ui.colored_label(
                        color(&e.kind),
                        format!("{}   /   {}   /   {}", e.kind, e.op, e.result),
                    );
                    let info = format!(
                        "{}\n{}  {}\n{}\n\n{}",
                        e.stamp(true),
                        e.app,
                        if e.pid == 0 {
                            "• PID not reported".into()
                        } else {
                            format!("• PID {}", e.pid)
                        },
                        e.target,
                        e.detail
                    );
                    if e.kind=="Network"{
                     ui.colored_label(DIM,"Windows reports endpoints and transfer sizes. For HTTP bodies, open a HAR capture or follow an HTTP log.");
                     if ui.button("Inspect requests").clicked(){self.inspector.open=true;self.details=None;}
                    }
                    if ui.button("Copy details").clicked() {
                        ctx.copy_text(info.clone());
                    }
                    ScrollArea::vertical().max_height(450.).show(ui, |ui| {
                        ui.add(
                            Label::new(RichText::new(info).monospace())
                                .wrap()
                                .selectable(true),
                        );
                    });
                });
            if !open {
                self.details = None;
            }
        }
    }
}

#[test]
fn roundtrip() {
    let e = Entry::new(
        "Firewall",
        "setup.exe",
        0,
        "Rule added",
        "Test".into(),
        "Recorded",
    );
    let f = std::env::temp_dir().join(format!("trace-test-{}.jsonl", std::process::id()));
    std::fs::File::create_new(&f)
        .unwrap()
        .write_all(&serde_json::to_vec(&e).unwrap())
        .unwrap();
    let data = load_log(&f).unwrap();
    std::fs::remove_file(&f).unwrap();
    assert_eq!(data[0].time, e.time);
    assert_eq!(data[0].target, "Test");
    assert!(!data[0].alert);
}
