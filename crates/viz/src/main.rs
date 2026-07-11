//! The `viz` binary: a live TUI of the mixnet.
//!
//! Interactive mode (default) needs a terminal. `--headless --secs N` runs the
//! simulation without a TTY and prints a text snapshot (used in CI / tests).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser;
use rand::rngs::OsRng;
use rand::Rng;

use mixnet_client::cover::send_one_cover;
use mixnet_client::mixnet::{MixnetClient, MixnetRequestOptions};
use mixnet_viz::{spawn_visual_mixnet, VizState};

#[derive(Parser, Debug)]
#[command(about = "Live TUI visualizer for the educational mixnet.")]
struct Args {
    /// Mean per-hop mixing delay (ms).
    #[arg(long, default_value_t = 60.0)]
    mean_delay_ms: f64,
    /// Mean gap between real requests (ms).
    #[arg(long, default_value_t = 900.0)]
    real_mean_ms: f64,
    /// Mean gap between cover packets (ms).
    #[arg(long, default_value_t = 250.0)]
    cover_mean_ms: f64,
    /// Run without a TTY for this many seconds, then print a snapshot.
    #[arg(long)]
    headless: bool,
    /// Duration for headless mode.
    #[arg(long, default_value_t = 5)]
    secs: u64,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let state = Arc::new(Mutex::new(VizState::default()));
    let (topology, dest) = spawn_visual_mixnet(Arc::clone(&state), args.mean_delay_ms).await?;
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Traffic drivers.
    spawn_real_driver(
        topology.clone(),
        dest.to_string(),
        args.real_mean_ms,
        Arc::clone(&state),
    );
    spawn_cover_driver(topology, args.cover_mean_ms, Arc::clone(&state));

    if args.headless {
        run_headless(state, args.secs).await
    } else {
        tui::run(state).await
    }
}

fn exp_gap(mean_ms: f64) -> Duration {
    let u: f64 = OsRng.gen_range(0.0..1.0);
    Duration::from_secs_f64((-mean_ms * (1.0 - u).ln()).max(1.0) / 1000.0)
}

fn spawn_real_driver(
    topology: mixnet_node::topology::Topology,
    dest: String,
    mean_ms: f64,
    state: Arc<Mutex<VizState>>,
) {
    tokio::spawn(async move {
        let client = match MixnetClient::bind(topology).await {
            Ok(c) => c,
            Err(_) => return,
        };
        loop {
            tokio::time::sleep(exp_gap(mean_ms)).await;
            {
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                st.real_sent += 1;
                st.push_log('●', "real request injected at entry");
            }
            let opts = MixnetRequestOptions {
                dest: dest.clone(),
                request: format!("GET / HTTP/1.0\r\nHost: {dest}\r\n\r\n").into_bytes(),
                timeout: Duration::from_secs(8),
            };
            if client.request(&opts).await.is_ok() {
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                st.replies_received += 1;
                st.push_log('★', "real reply received (round-trip complete)");
            }
        }
    });
}

fn spawn_cover_driver(
    topology: mixnet_node::topology::Topology,
    mean_ms: f64,
    state: Arc<Mutex<VizState>>,
) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(exp_gap(mean_ms)).await;
            if send_one_cover(&topology).await.is_ok() {
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                st.cover_sent += 1;
                st.push_log('○', "cover (loop) packet injected at entry");
            }
        }
    });
}

async fn run_headless(state: Arc<Mutex<VizState>>, secs: u64) -> anyhow::Result<()> {
    tokio::time::sleep(Duration::from_secs(secs)).await;
    let st = state.lock().unwrap_or_else(|e| e.into_inner());
    println!("mixnet visualizer — headless snapshot after {secs}s\n");
    println!("path:");
    let path = st
        .nodes
        .iter()
        .map(|n| format!("[{} {}]", n.id, n.role))
        .collect::<Vec<_>>()
        .join("  ─→  ");
    println!("  {path}\n");
    println!(
        "{:<8} {:>8} {:>8} {:>8} {:>8} {:>10}",
        "node", "fwd", "deliver", "reply", "drop", "lastDelay"
    );
    for n in &st.nodes {
        println!(
            "{:<8} {:>8} {:>8} {:>8} {:>8} {:>8}ms",
            n.id, n.forwarded, n.delivered, n.replies, n.dropped, n.last_delay_ms
        );
    }
    println!(
        "\ntotals: real_sent={}  cover_sent={}  replies_received={}",
        st.real_sent, st.cover_sent, st.replies_received
    );
    println!("(● real  ○ cover  → forward  ◎ exit  ★ reply  ✕ drop)");
    if st.real_sent > 0 && st.cover_sent > 0 {
        println!(
            "\nBoth real and cover traffic flowed — on the entry link they are the same size."
        );
    }
    Ok(())
}

/// Interactive TUI rendering, isolated so headless mode needs no terminal.
mod tui {
    use std::io::Stdout;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use crossterm::event::{self, Event, KeyCode};
    use crossterm::terminal::{
        disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
    };
    use crossterm::ExecutableCommand;
    use ratatui::prelude::*;
    use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, Paragraph};

    use mixnet_viz::VizState;

    pub async fn run(state: Arc<Mutex<VizState>>) -> anyhow::Result<()> {
        enable_raw_mode()?;
        let mut stdout = std::io::stdout();
        stdout.execute(EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        let mut terminal = Terminal::new(backend)?;

        let res = event_loop(&mut terminal, state).await;

        disable_raw_mode()?;
        terminal.backend_mut().execute(LeaveAlternateScreen)?;
        terminal.show_cursor()?;
        res
    }

    async fn event_loop(
        terminal: &mut Terminal<CrosstermBackend<Stdout>>,
        state: Arc<Mutex<VizState>>,
    ) -> anyhow::Result<()> {
        let mut ticker = tokio::time::interval(Duration::from_millis(120));
        loop {
            ticker.tick().await;
            {
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                st.decay();
            }
            terminal.draw(|f| draw(f, &state))?;

            // Non-blocking key check.
            if event::poll(Duration::from_millis(0))? {
                if let Event::Key(k) = event::read()? {
                    if matches!(k.code, KeyCode::Char('q') | KeyCode::Esc) {
                        return Ok(());
                    }
                }
            }
        }
    }

    fn draw(f: &mut Frame, state: &Arc<Mutex<VizState>>) {
        let st = state.lock().unwrap_or_else(|e| e.into_inner());
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(8),
                Constraint::Length(3),
                Constraint::Min(5),
            ])
            .split(f.area());

        // Title.
        let title = Paragraph::new("Educational Mixnet dVPN — live hop path (q to quit)")
            .style(Style::default().add_modifier(Modifier::BOLD))
            .block(Block::default().borders(Borders::ALL));
        f.render_widget(title, chunks[0]);

        // Node path row.
        let n = st.nodes.len().max(1);
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints(vec![Constraint::Ratio(1, n as u32); n])
            .split(chunks[1]);
        for (i, node) in st.nodes.iter().enumerate() {
            let active = node.activity > 0;
            let border = if active {
                Color::Yellow
            } else {
                Color::DarkGray
            };
            let block = Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(border))
                .title(format!(" {} ", node.id));
            let inner = block.inner(cols[i]);
            f.render_widget(block, cols[i]);
            let rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(1); 5])
                .split(inner);
            let line = |s: String| Paragraph::new(s);
            f.render_widget(line(format!("role: {}", node.role)), rows[0]);
            f.render_widget(line(format!("fwd:  {}", node.forwarded)), rows[1]);
            f.render_widget(line(format!("drop: {}", node.dropped)), rows[2]);
            f.render_widget(line(format!("delay:{}ms", node.last_delay_ms)), rows[3]);
            let g = Gauge::default()
                .gauge_style(Style::default().fg(Color::Cyan))
                .ratio(node.activity as f64 / 255.0)
                .label("");
            f.render_widget(g, rows[4]);
        }

        // Totals.
        let totals = Paragraph::new(format!(
            "real sent: {}   cover sent: {}   replies: {}   legend: ● real  ○ cover  → fwd  ◎ exit  ★ reply  ✕ drop",
            st.real_sent, st.cover_sent, st.replies_received
        ))
        .block(Block::default().borders(Borders::ALL).title(" traffic "));
        f.render_widget(totals, chunks[2]);

        // Event log.
        let items: Vec<ListItem> = st
            .log
            .iter()
            .take(chunks[3].height as usize)
            .map(|l| {
                let color = match l.glyph {
                    '●' | '★' => Color::Green,
                    '○' => Color::Blue,
                    '✕' => Color::Red,
                    '◎' => Color::Magenta,
                    _ => Color::Gray,
                };
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{} ", l.glyph), Style::default().fg(color)),
                    Span::raw(l.text.clone()),
                ]))
            })
            .collect();
        let log = List::new(items).block(Block::default().borders(Borders::ALL).title(" events "));
        f.render_widget(log, chunks[3]);
    }
}
