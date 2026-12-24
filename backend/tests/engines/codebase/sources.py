"""Synthetic sources shared by the parser tests and the test engines (no registration here)."""

from typing import Any

HELLO = {
    "python": b'print("hello")\n',
    "javascript": b'console.log("hello");\n',
    "typescript": b'const s: string = "hello";\nconsole.log(s);\n',
    "java": b'class A { public static void main(String[] a) { System.out.println("hello"); } }\n',
    "c": b'#include <stdio.h>\nint main(void) { printf("hello\\n"); return 0; }\n',
    "cpp": b'#include <iostream>\nint main() { std::cout << "hello"; return 0; }\n',
    "go": b'package main\nimport "fmt"\nfunc main() { fmt.Println("hello") }\n',
    "php": b'<?php echo "hi";',
    "ruby": b'puts "hello"\n',
    "rust": b'fn main() {\n    println!("hello");\n}\n',
    "csharp": b'class A { static void Main() { System.Console.WriteLine("hello"); } }\n',
    "yaml": b"a: 1\n",
    "hcl": b'resource "x" "y" {}\n',
}
DEPTH = 10_000
NESTED = (b"(" * DEPTH + b")" * DEPTH, b"[" * DEPTH + b"]" * DEPTH, b"{" * DEPTH + b"}" * DEPTH)
# Bare brackets are only text in PHP (no <?php) and an error at HCL's top level, so those two
# get a wrapper that puts the brackets where the grammar really nests them.
_NESTED_WRAP = {"php": (b"<?php ", b";"), "hcl": (b"a = ", b"\n")}


def nested(language: str) -> tuple[bytes, ...]:
    head, tail = _NESTED_WRAP.get(language, (b"", b""))
    return tuple(head + source + tail for source in NESTED)


def max_depth(node: Any) -> int:
    """Depth of the deepest node under a tree-sitter node, walked without recursion."""
    cursor, depth, deepest = node.walk(), 0, 0
    while True:
        if cursor.goto_first_child():
            depth += 1
            deepest = max(deepest, depth)
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return deepest
            depth -= 1


# Synthetic, realistic-shaped source units (written for these tests, not taken from any project).
# `{n}` is replaced by a counter so repeated units declare distinct names.
UNITS = {
    "php": b"""<?php
namespace App\\Http\\Controllers{n};

use App\\Models\\User;
use Illuminate\\Http\\Request;

/** Lists and updates users. */
class UserController{n} extends Controller
{
    private array $cache = [];

    public function index(Request $request): array
    {
        $page = (int) $request->query('page', 1);
        $users = User::where('active', true)->orderBy('name')->paginate(20, ['*'], 'page', $page);
        foreach ($users as $i => $user) {
            $this->cache[$user->id] = sprintf("%s <%s>", $user->name, $user->email);
        }
        return ['data' => $users, 'count' => count($this->cache)];
    }

    public function update(Request $request, int $id): ?User
    {
        $user = User::find($id);
        if ($user === null) {
            return null;
        }
        $user->name = trim($request->input('name') ?? '');
        $user->save();
        return $user;
    }
}
?>
<div class="user-list">
  <?php foreach ($items ?? [] as $item): ?>
    <span><?= htmlspecialchars($item, ENT_QUOTES) ?></span>
  <?php endforeach; ?>
</div>
""",
    "ruby": b"""module Shop{n}
  # Keeps an order's line items and totals.
  class Order < ApplicationRecord
    has_many :line_items, dependent: :destroy
    validates :email, presence: true, format: { with: /\\A[^@\\s]+@[^@\\s]+\\z/ }
    scope :recent, -> { where("created_at > ?", 7.days.ago).order(created_at: :desc) }

    def total(currency = "EUR")
      sum = line_items.map { |item| item.price * item.quantity }.sum
      format("%.2f %s", sum, currency)
    end

    def add(product, quantity: 1)
      item = line_items.find_or_initialize_by(product_id: product.id)
      item.quantity = (item.quantity || 0) + quantity
      item.save!
      self
    rescue ActiveRecord::RecordInvalid => e
      Rails.logger.warn("could not add: #{e.message}")
      nil
    end
  end
end
""",
    "rust": b"""/// Parses and sums a list of records.
pub mod records{n} {
    use std::collections::HashMap;
    use std::fmt;

    #[derive(Debug, Clone, PartialEq)]
    pub struct Record {
        pub name: String,
        pub value: i64,
    }

    impl fmt::Display for Record {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}={}", self.name, self.value)
        }
    }

    pub fn parse(line: &str) -> Result<Record, String> {
        let mut parts = line.splitn(2, '=');
        let name = parts.next().ok_or("no name")?.trim().to_string();
        let value = parts
            .next()
            .ok_or_else(|| format!("no value for {}", name))?
            .trim()
            .parse::<i64>()
            .map_err(|e| e.to_string())?;
        Ok(Record { name, value })
    }

    pub fn totals<'a>(records: impl Iterator<Item = &'a Record>) -> HashMap<&'a str, i64> {
        let mut out = HashMap::new();
        for r in records {
            *out.entry(r.name.as_str()).or_insert(0) += r.value;
        }
        out
    }
}
""",
    "csharp": b"""namespace Billing{n}
{
    using System;
    using System.Collections.Generic;
    using System.Linq;
    using System.Threading.Tasks;

    /// <summary>Computes invoice totals.</summary>
    public sealed class InvoiceService
    {
        private readonly Dictionary<string, decimal> _rates = new();

        public InvoiceService(IEnumerable<KeyValuePair<string, decimal>> rates)
        {
            foreach (var (key, value) in rates)
            {
                _rates[key] = value;
            }
        }

        public async Task<decimal> TotalAsync(IReadOnlyList<Line> lines, string country)
        {
            await Task.Yield();
            var rate = _rates.TryGetValue(country, out var r) ? r : 0m;
            var net = lines.Where(l => l.Quantity > 0).Sum(l => l.Price * l.Quantity);
            return Math.Round(net * (1 + rate), 2, MidpointRounding.AwayFromZero);
        }

        public record Line(string Sku, decimal Price, int Quantity);
    }
}
""",
    "yaml": b"""# Deployment for service {n}
- apiVersion: apps/v1
  kind: Deployment
  metadata:
    name: web-{n}
    labels: {app: web-{n}, tier: frontend}
  spec:
    replicas: 3
    selector:
      matchLabels:
        app: web-{n}
    template:
      metadata:
        labels:
          app: web-{n}
      spec:
        containers:
          - name: web
            image: "registry.example.com/web:1.4.{n}"
            ports:
              - containerPort: 8080
            env:
              - name: LOG_LEVEL
                value: info
              - name: GREETING
                value: >
                  Hello and welcome,
                  folded text here.
            resources:
              limits: {cpu: "500m", memory: 256Mi}
""",
    "hcl": b"""variable "region_{n}" {
  type    = string
  default = "eu-west-1"
}

resource "aws_security_group" "web_{n}" {
  name        = "web-${var.region_{n}}-{n}"
  description = "Web tier"
  vpc_id      = aws_vpc.main.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  tags = merge(local.common_tags, { Name = "web-{n}" })
}

locals {
  subnets_{n} = [for i, az in var.zones : cidrsubnet("10.0.0.0/16", 8, i) if az != ""]
}

output "sg_{n}" {
  value = aws_security_group.web_{n}.id
}
""",
}


def realistic(language: str, size: int) -> bytes:
    """About `size` bytes of the language's unit, repeated with distinct names."""
    unit, parts, total, n = UNITS[language], [], 0, 0
    while total < size:
        part = unit.replace(b"{n}", str(n).encode())
        parts.append(part)
        total, n = total + len(part), n + 1
    return b"".join(parts)


# Fifty sizes from 5 KB to 200 KB, evenly spread on a log scale.
REALISTIC_SIZES = tuple(round(5_000 * 40 ** (i / 49)) for i in range(50))
