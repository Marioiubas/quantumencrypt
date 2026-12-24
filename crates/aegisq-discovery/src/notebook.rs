//! Jupyter notebooks (`.ipynb`): the code cells, joined, as one source text
//! in the kernel's language, with each line mapped back to the line of the
//! notebook file that holds it (DA-7).
//!
//! A notebook is JSON, so its code is in strings and no source rule matched
//! it: a notebook full of `rsa.generate_private_key(..., key_size=1024)` was
//! "text that no detector recognised", a declared scope exclusion, and the
//! scan read as complete. Markdown and raw cells and outputs are not read.
//! Lines starting with `%` or `!` (IPython magics and shell escapes) become
//! blank lines.

use crate::source::line_ends;
use serde_json::Value;

/// The code of a notebook's code cells.
#[derive(Debug)]
pub struct Notebook {
    /// The extension whose rules the code gets (`py`, `r`, ...), from the
    /// kernel's language; `None` when the kernel names no language AegisQ
    /// knows, with [`Self::kernel`] naming it.
    pub ext: Option<&'static str>,
    /// The kernel language as the notebook names it, lower case
    /// (`python` when it names none, the Jupyter default).
    pub kernel: String,
    /// The code cells, one line per source line, cells separated by a blank
    /// line.
    pub text: String,
    /// For each line of `text` (index = line - 1), the 1-based line of the
    /// notebook file it came from.
    pub lines: Vec<usize>,
}

/// The extension AegisQ reads a kernel language as.
fn kernel_ext(kernel: &str) -> Option<&'static str> {
    Some(match kernel {
        "python" | "python2" | "python3" | "ipython" => "py",
        "javascript" | "node" | "nodejs" => "js",
        "typescript" => "ts",
        "java" => "java",
        "kotlin" => "kt",
        "scala" => "scala",
        "groovy" => "groovy",
        "go" => "go",
        "rust" => "rs",
        "c" => "c",
        k if k.starts_with("c++") || k == "cpp" => "cpp",
        "c#" | "csharp" => "cs",
        "ruby" => "rb",
        "php" => "php",
        // Languages without rules: counted as such by the caller.
        "r" => "r",
        "julia" => "jl",
        "bash" | "sh" | "shell" => "sh",
        "powershell" => "ps1",
        "f#" | "fsharp" => "fs",
        "haskell" => "hs",
        "clojure" => "clj",
        "lua" => "lua",
        "perl" => "pl",
        _ => return None,
    })
}

/// Line starts of `raw`, for byte offset to 1-based line.
struct Lines(Vec<usize>);

impl Lines {
    fn new(raw: &str) -> Self {
        Lines(std::iter::once(0).chain(raw.match_indices('\n').map(|(i, _)| i + 1)).collect())
    }

    fn line_of(&self, offset: usize) -> usize {
        self.0.partition_point(|&s| s <= offset)
    }
}

/// Read `raw` as a notebook. `None`: not a JSON object with `cells` (nbformat
/// 4) or `worksheets` (nbformat 3).
pub fn code(raw: &str) -> Option<Notebook> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let meta = v.get("metadata");
    let kernel = meta
        .and_then(|m| m.pointer("/kernelspec/language").or_else(|| m.pointer("/language_info/name")))
        .and_then(Value::as_str)
        .unwrap_or("python")
        .trim()
        .to_ascii_lowercase();
    let mut cells: Vec<&Value> = Vec::new();
    let mut field = "source";
    if let Some(c) = v.get("cells").and_then(Value::as_array) {
        cells.extend(c);
    } else {
        let ws = v.get("worksheets").and_then(Value::as_array)?;
        field = "input";
        for w in ws {
            cells.extend(w.get("cells").and_then(Value::as_array).into_iter().flatten());
        }
    }

    let index = Lines::new(raw);
    let mut cursor = 0usize;
    // Find the JSON encoding of `s` in `raw` at or after the cursor: the
    // line it starts on. Not found (the file escapes differently): the line
    // of the cursor.
    let mut locate = |s: &str| -> usize {
        let encoded = serde_json::to_string(s).unwrap_or_default();
        match raw.get(cursor..).and_then(|rest| rest.find(&encoded)) {
            Some(i) => {
                let at = cursor + i;
                cursor = at + encoded.len();
                index.line_of(at)
            }
            None => index.line_of(cursor),
        }
    };

    let (mut text, mut lines) = (String::new(), Vec::new());
    for cell in cells {
        if cell.get("cell_type").and_then(Value::as_str) != Some("code") {
            continue;
        }
        let parts: Vec<(String, usize)> = match cell.get(field) {
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .flat_map(|s| {
                    let line = locate(s);
                    line_ends(s).split_inclusive('\n').map(move |l| (l.to_string(), line)).collect::<Vec<_>>()
                })
                .collect(),
            Some(Value::String(s)) => {
                let line = locate(s);
                line_ends(s).split_inclusive('\n').map(|l| (l.to_string(), line)).collect()
            }
            _ => continue,
        };
        let mut last = 1;
        for (l, raw_line) in parts {
            let body = l.trim_end_matches(['\n', '\r']);
            let t = body.trim_start();
            if !(t.starts_with('%') || t.starts_with('!')) {
                text.push_str(body);
            }
            text.push('\n');
            lines.push(raw_line);
            last = raw_line;
        }
        text.push('\n');
        lines.push(last);
    }
    Some(Notebook { ext: kernel_ext(&kernel), kernel, text, lines })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NB: &str = r#"{
 "cells": [
  {
   "cell_type": "markdown",
   "source": ["rsa.generate_private_key(key_size=512) in prose\n"]
  },
  {
   "cell_type": "code",
   "source": [
    "%pip install cryptography\n",
    "from cryptography.hazmat.primitives.asymmetric import rsa\n",
    "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
   ],
   "outputs": [{"text": ["hashlib.md5()\n"]}]
  },
  {
   "cell_type": "code",
   "source": "import hashlib\nh = hashlib.md5(b'x')"
  }
 ],
 "metadata": {"kernelspec": {"language": "python", "name": "python3"}},
 "nbformat": 4
}
"#;

    #[test]
    fn code_cells_only_with_magics_blanked_and_lines_mapped_back() {
        let nb = code(NB).unwrap();
        assert_eq!(nb.ext, Some("py"));
        let lines: Vec<&str> = nb.text.lines().collect();
        assert_eq!(
            lines,
            [
                "",
                "from cryptography.hazmat.primitives.asymmetric import rsa",
                "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)",
                "",
                "import hashlib",
                "h = hashlib.md5(b'x')",
                "",
            ]
        );
        assert_eq!(nb.lines.len(), lines.len());
        // The array form maps each line to its own line of the file; the
        // string form maps the whole cell to the line of its string.
        assert_eq!(&nb.lines[..3], [10, 11, 12]);
        assert_eq!(&nb.lines[4..6], [18, 18]);
        assert!(!nb.text.contains("512"), "markdown is not code");
        assert!(!nb.text.contains("hashlib.md5()\n"), "outputs are not code");
    }

    /// U2-F11: a lone carriage return ends a line of Python in a cell too.
    #[test]
    fn a_lone_carriage_return_ends_a_line_of_a_cell() {
        let nb = |source: &str| code(&format!(r#"{{"cells": [{{"cell_type": "code", "source": {source}}}]}}"#)).unwrap();
        for n in [nb(r#""x = 1 # a\rhashlib.md5(b)""#), nb(r#"["x = 1 # a\r", "hashlib.md5(b)"]"#), nb(r#"["x = 1 # a\rhashlib.md5(b)"]"#)]
        {
            assert_eq!(n.text.lines().take(2).collect::<Vec<_>>(), ["x = 1 # a", "hashlib.md5(b)"]);
            assert_eq!(n.lines.len(), n.text.lines().count());
        }
    }

    #[test]
    fn kernels_name_the_rules_and_unknown_or_invalid_input_is_said() {
        let with = |lang: &str| format!(r#"{{"cells": [], "metadata": {{"kernelspec": {{"language": "{lang}"}}}}}}"#);
        assert_eq!(code(&with("R")).unwrap().ext, Some("r"));
        assert_eq!(code(&with("C++17")).unwrap().ext, Some("cpp"));
        let n = code(&with("brainfuck")).unwrap();
        assert_eq!((n.ext, n.kernel.as_str()), (None, "brainfuck"));
        assert_eq!(code(r#"{"cells": []}"#).unwrap().ext, Some("py"), "Jupyter's default kernel");
        assert!(code("not json").is_none());
        assert!(code(r#"{"no": "cells"}"#).is_none());
        let v3 = r#"{"worksheets": [{"cells": [{"cell_type": "code", "input": ["import hashlib\n", "hashlib.md5()\n"]}]}]}"#;
        assert_eq!(code(v3).unwrap().text, "import hashlib\nhashlib.md5()\n\n");
    }
}
