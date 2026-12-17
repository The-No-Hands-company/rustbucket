use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let ico_path = out_dir.join("rustbucket.ico");
    let rc_path = out_dir.join("rustbucket.rc");
    let res_path = out_dir.join("rustbucket.res.o");

    // Generate a 32x32 RGBA/BGRA .ico file
    let w = 32u32;
    let h = 32u32;
    let bmp_size = 40 + (w * h * 4) + (h * 4);
    let mut ico = Vec::with_capacity(22 + bmp_size as usize);
    // ICONDIR
    ico.extend_from_slice(&0u16.to_le_bytes());
    ico.extend_from_slice(&1u16.to_le_bytes()); // icon type
    ico.extend_from_slice(&1u16.to_le_bytes()); // 1 image
    // ICONDIRENTRY
    ico.push(w as u8);
    ico.push(h as u8);
    ico.push(0);
    ico.push(0);
    ico.extend_from_slice(&1u16.to_le_bytes());
    ico.extend_from_slice(&32u16.to_le_bytes());
    ico.extend_from_slice(&bmp_size.to_le_bytes());
    ico.extend_from_slice(&22u32.to_le_bytes());
    // BITMAPINFOHEADER (height * 2 for XOR + AND)
    ico.extend_from_slice(&40u32.to_le_bytes());
    ico.extend_from_slice(&(w as i32).to_le_bytes());
    ico.extend_from_slice(&((h * 2) as i32).to_le_bytes());
    ico.extend_from_slice(&1u16.to_le_bytes());
    ico.extend_from_slice(&32u16.to_le_bytes());
    ico.extend_from_slice(&0u32.to_le_bytes());
    ico.extend_from_slice(&(w * h * 4).to_le_bytes());
    ico.extend_from_slice(&[0u8; 16]);
    // Bottom-up BGRA pixels
    for y in (0..h as i32).rev() {
        for x in 0..w as i32 {
            let dx = x - 16;
            let dy = y - 16;
            let in_box = dx.abs() <= 12 && dy.abs() <= 12;
            let on_rim = in_box && (dx.abs() >= 10 || dy.abs() >= 10);
            let on_stripe = in_box && (-7..=-4).contains(&dy);
            let (r, g, b, a) = if on_rim {
                (70, 82, 96, 255)
            } else if on_stripe {
                (235, 130, 52, 255)
            } else if in_box {
                (196, 92, 36, 255)
            } else {
                (0, 0, 0, 0)
            };
            ico.extend_from_slice(&[b, g, r, a]);
        }
    }
    // AND mask (zeros)
    ico.extend_from_slice(&vec![0u8; (h * 4) as usize]);
    fs::write(&ico_path, &ico).unwrap();

    let ico_escaped = ico_path.display().to_string().replace('\\', "/");
    fs::write(&rc_path, format!("1 ICON \"{ico_escaped}\"\n")).unwrap();

    let windres = [
        "windres",
        r"C:\msys64\ucrt64\bin\windres.exe",
    ]
    .into_iter()
    .find(|cand| {
        Command::new(cand)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    });

    if let Some(wr) = windres {
        let status = Command::new(wr)
            .args([
                rc_path.to_str().unwrap(),
                "-O",
                "coff",
                "-o",
                res_path.to_str().unwrap(),
            ])
            .status();
        if let Ok(s) = status
            && s.success() {
                println!("cargo:rustc-link-arg={}", res_path.display());
            }
    }
}
