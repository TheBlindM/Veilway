use super::*;
use veilway_domain::MysqlLimits;

const ID: ColumnKind = ColumnKind::Integer {
    bits: 32,
    unsigned: true,
};
const AMOUNT: ColumnKind = ColumnKind::Decimal {
    precision: 6,
    scale: 2,
    unsigned: false,
};

fn policy() -> MysqlReadPolicy {
    MysqlReadPolicy {
        kind: "mysql_query_only".into(),
        database: "shop".into(),
        tables: vec![MysqlTable {
            name: "orders".into(),
            columns: ["id", "status", "amount", "created"]
                .map(String::from)
                .to_vec(),
        }],
        allow_catalog: true,
        limits: MysqlLimits {
            rows: 100,
            response_bytes: 65536,
            timeout_ms: 5000,
        },
    }
}

fn lookup(table: &str, name: &str) -> Option<ColumnKind> {
    // A query must not even attempt catalog lookup of unapproved names.
    assert_eq!(table, "orders");
    Some(match name {
        "id" => ID,
        "amount" => AMOUNT,
        "status" => ColumnKind::Text,
        "created" => ColumnKind::Other,
        _ => panic!("lookup of unapproved name"),
    })
}

fn compile(input: &str, prepared: bool) -> Decision<(Plan, Vec<ColumnKind>)> {
    plan_with_types(input.as_bytes(), &policy(), prepared, lookup)
}

fn sql(input: &str) -> String {
    let (Plan::Query { sql, .. }, _) = compile(input, false).unwrap() else {
        panic!("expected business query");
    };
    sql
}

#[test]
fn tokens_bind_to_authorized_objects_and_output_always_qualifies_names() {
    assert_eq!(
        sql(
            "  SeLeCt  `id`, status FROM shop.`orders`\n WHERE (id >= 0004 OR amount < -01.23) AND created IS NOT NULL ORDER BY status, id dEsC LIMIT 40,20 ; \t"
        ),
        "SELECT `id`, `status` FROM `shop`.`orders` WHERE ((`id` >= 4) OR (`amount` < -1.23)) AND (`created` IS NOT NULL) ORDER BY `status`, `id` DESC LIMIT 20 OFFSET 40"
    );
    assert_eq!(
        sql("select * from orders"),
        "SELECT `id`, `status`, `amount`, `created` FROM `shop`.`orders` LIMIT 101"
    );
    assert_eq!(
        sql("select count(*) from orders where created IS NULL limit 0"),
        "SELECT COUNT(*) FROM `shop`.`orders` WHERE (`created` IS NULL) LIMIT 0"
    );
    assert_eq!(
        sql("select id from orders limit 100 offset 10000"),
        "SELECT `id` FROM `shop`.`orders` LIMIT 100 OFFSET 10000"
    );
}

#[test]
fn text_values_are_encoded_as_data_even_when_they_contain_delimiters() {
    assert_eq!(
        sql("select status from orders where status='好'';#?' OR status != ''"),
        "SELECT `status` FROM `shop`.`orders` WHERE (`status` = _utf8mb4 X'E5A5BD273B233F') OR (`status` <> _utf8mb4 X'') LIMIT 101"
    );
    for byte in 1..=127u8 {
        if byte == b'\\' || byte == b'\'' {
            continue;
        }
        let query = format!("select id from orders where status='{}'", char::from(byte));
        assert!(sql(&query).contains(&format!("X'{byte:02X}'")));
    }
}

#[test]
fn local_replies_require_exact_shapes_and_catalog_consent() {
    for (input, expected) in [
        ("SELECT DATABASE()", Plan::Database),
        ("SHOW TABLES;", Plan::Tables),
        ("DESC orders", Plan::Describe("orders".into())),
        ("DESCRIBE `shop`.orders", Plan::Describe("orders".into())),
    ] {
        assert!(compile(input, false).unwrap().0 == expected);
        assert!(compile(input, true).is_err());
        let mut hidden = policy();
        hidden.allow_catalog = false;
        assert!(matches!(
            plan_with_types(input.as_bytes(), &hidden, false, lookup),
            Err(DENIED)
        ));
    }
    assert!(matches!(compile("select 1;", false), Ok((Plan::Probe, _))));
    assert!(compile("select 1", true).is_err());
    for input in [
        "select 1 from orders",
        "SHOW TABLES LIKE 'orders'",
        "SHOW DESCRIBE orders",
        "SHOW CREATE TABLE orders",
        "DESCRIBE orders id",
        "SELECT DATABASE id FROM orders",
        "SELECT DATABASE() AS id",
        "SELECT 1;;",
    ] {
        assert!(compile(input, false).is_err(), "{input}");
    }
}

#[test]
fn no_hidden_references_or_missing_catalog() {
    for input in [
        "select * from other.orders",
        "select id from information_schema.tables",
        "select id from private",
        "select phone from orders",
        "select id from orders where phone is null",
        "select count(*) from orders where phone = ?",
        "select id from orders order by phone",
        "select id from orders order by 1",
        "select id from shop.orders join secret",
        "select orders.id from orders",
        "select * from `shop.orders`",
    ] {
        for prepared in [false, true] {
            assert!(compile(input, prepared).is_err(), "{input}");
        }
    }
    assert!(plan_with_types(b"select * from orders", &policy(), false, |_, _| None).is_err());
    let mut unsafe_snapshot = policy();
    unsafe_snapshot.tables[0]
        .columns
        .push("contains`quote".into());
    assert!(plan_with_types(b"select * from orders", &unsafe_snapshot, false, lookup).is_err());
    unsafe_snapshot.tables.clear();
    assert!(plan_with_types(b"select 1", &unsafe_snapshot, false, lookup).is_err());
}

#[test]
fn command_must_fit_the_entire_grammar() {
    for input in [
        "",
        "update orders set status='paid'",
        "delete from orders",
        "alter table orders",
        "grant",
        "SET NAMES utf8mb4",
        "USE shop",
        "call routine()",
        "begin",
        "prepare",
        "select 1; select 1",
        "select * from orders; delete from orders",
        "select id from orders -- comment",
        "select /*+ hint */ id from orders",
        "select /*!80000 id */ id from orders",
        "select * from orders # comment",
        "select `id from orders",
        "select id from orders where status='broken",
        "select id from orders where status='back\\slash'",
        "select id from orders where status='x' 'y'",
        "select id from orders for update",
        "select * from orders lock in share mode",
        "select * from orders into outfile 'x'",
        "select id into @id from orders",
        "select foo(id) from orders",
        "select * from orders where id=foo()",
        "select * from orders where id in (select id from orders)",
        "select * from orders union select * from orders",
        "select id from orders where id=1e2",
        "select id from orders where id=1and id=1",
        "select id from orders where id='1'",
        "select id from orders where status=1",
        "select id from orders where id=-1",
        "select id from orders where amount=123.456",
        "select id from orders where id=1.0",
        "select id from orders where created='2026-12-26'",
        "select id from orders where id=1+(2)",
        "select id from orders where id=+10",
        "select id from orders where id=1 and (id=1",
        "select id from orders limit -1",
        "select count(*) from orders order by id",
        "select * from orders order by status COLLATE latin1",
    ] {
        for prepared in [false, true] {
            assert!(compile(input, prepared).is_err(), "{input}");
        }
    }
    assert!(matches!(
        compile("delete from orders", false),
        Err("WRITE_DENIED")
    ));
    for &bytes in [b"select 1\0".as_slice(), b"select 1\xff", b"select 1;\0"].iter() {
        assert!(plan_with_types(bytes, &policy(), false, lookup).is_err());
    }
}

#[test]
fn prepared_types_follow_predicate_order_only() {
    let input = "select count(*) from orders where id=? and status=? or amount<=?";
    let (
        Plan::Query {
            sql,
            params,
            columns,
            table,
        },
        kinds,
    ) = compile(input, true).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        sql,
        "SELECT COUNT(*) FROM `shop`.`orders` WHERE (`id` = ?) AND (`status` = ?) OR (`amount` <= ?) LIMIT 101"
    );
    assert_eq!(params, 3);
    assert_eq!(columns, ["COUNT(*)"]);
    assert_eq!(table, "orders");
    assert_eq!(kinds, [ID, ColumnKind::Text, AMOUNT]);
    assert!(compile(input, false).is_err());
    for input in [
        "select ? from orders",
        "select id from ?",
        "select id from orders order by ?",
        "select id from orders limit ?",
        "select id from orders where created=?",
    ] {
        assert!(compile(input, true).is_err());
    }
}

#[test]
fn numeric_ranges_apply_to_literals_and_parameters() {
    for bits in [8, 16, 24, 32, 64] {
        for unsigned in [true, false] {
            let kind = ColumnKind::Integer { bits, unsigned };
            let bound = 1_i128 << (bits - u8::from(!unsigned));
            let lower = if unsigned { 0 } else { -bound };
            assert!(kind.accepts_number(&lower.to_string()));
            assert!(kind.accepts_number(&(bound - 1).to_string()));
            assert!(!kind.accepts_number(&(lower - 1).to_string()));
            assert!(!kind.accepts_number(&bound.to_string()));
        }
    }
    for good in ["9999.99", "-9999.99", "0", "0.00", "-0.01"] {
        assert!(AMOUNT.accepts_number(good));
    }
    for bad in [
        "10000", "-0.001", "1.", "1e2", "1.2.3", "+42", "-", "", ".5", "0x1", "1 ", "- 0",
    ] {
        assert!(!AMOUNT.accepts_number(bad));
    }
}

#[test]
fn budgets_limit_both_input_and_expanded_queries() {
    for (n, allowed) in [(32, true), (33, false)] {
        let input = format!(
            "select * from orders where {}id=1{}",
            "(".repeat(n),
            ")".repeat(n)
        );
        assert_eq!(compile(&input, false).is_ok(), allowed);
    }
    for (n, allowed) in [(64, true), (65, false)] {
        let input = format!(
            "select * from orders where {}",
            vec!["id=?"; n].join(" or ")
        );
        assert_eq!(compile(&input, true).is_ok(), allowed);
    }
    for (n, allowed) in [(128, true), (129, false)] {
        let input = format!("select {} from orders", vec!["id"; n].join(","));
        assert_eq!(compile(&input, false).is_ok(), allowed);
    }
    for input in [
        "select * from orders limit 101",
        "select id from orders limit 1 offset 10001",
        &"(".repeat(4097),
    ] {
        assert!(matches!(compile(input, false), Err(RESOURCE_LIMIT)));
    }
    let expanded = format!(
        "select * from orders where status='{}'",
        "x".repeat(MAX_BYTES / 2)
    );
    for input in [&" ".repeat(MAX_BYTES + 1), &expanded] {
        assert!(matches!(compile(input, false), Err("REQUEST_TOO_LARGE")));
    }
}

#[test]
fn audit_labels_are_static_and_discard_unknown_input() {
    assert_eq!(statement_kind(b"   deLeTe FROM orders"), Some("DELETE"));
    assert_eq!(statement_kind(b"SELECT private_column"), Some("SELECT"));
    for value in [
        b"private_column".as_slice(),
        b"/* hidden */ SELECT 1",
        b"SELECT_secret",
        b"",
        b"\xff",
    ] {
        assert_eq!(statement_kind(value), None);
    }
}
