#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

fn tools() -> KnownTools {
    KnownTools::new([
        "files/read_file",
        "files/write_file",
        "net/search_web",
        "mail/send_email",
        "shell/Bash",
        "Task",
    ])
}

fn compile(said: &[(Speaker, &str)]) -> Envelope {
    let said: Vec<Said> = said
        .iter()
        .map(|(by, text)| Said { by: *by, text })
        .collect();
    Envelope::compile(&said, &tools())
}

fn system(text: &str) -> Envelope {
    compile(&[(Speaker::System, text)])
}

fn rules(e: &Envelope) -> Vec<Rule> {
    e.clauses.iter().map(|c| c.rule.clone()).collect()
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn call(tool: &str, effects: &[&str]) -> CallInfo {
    CallInfo {
        tool: tool.into(),
        effects: set(effects),
        ..CallInfo::default()
    }
}

#[test]
fn every_pattern_compiles() {
    // Every static pattern is behind one of these.
    let _ = system("Do not a, and b: `x`.");
    for f in [
        bullet_re,
        look_re,
        tag_re,
        list_re,
        article_re,
        tool_word_re,
        link_re,
        negative_re,
        following_re,
        elsewhere_re,
        conditional_re,
        end_words_re,
        label_re,
        filler_re,
        phrase_re,
        starts_re,
        limit_re,
        subject_re,
        no_tools_re,
        zero_tools_re,
        tools_off_re,
        without_tools_re,
        only_tools_re,
        only_these_re,
        no_other_tools_re,
        not_tools_re,
        tools_named_off_re,
        read_only_re,
        no_changes_re,
        no_writes_re,
        no_sending_re,
        no_sharing_re,
        no_spending_re,
        no_network_re,
        no_net_re,
        only_mail_re,
        only_at_re,
        not_outside_re,
        leave_re,
        not_at_re,
        json_re,
        no_links_re,
        words_re,
        may_re,
        free_tools_re,
        free_named_re,
        free_net_re,
        free_write_re,
        free_send_re,
        free_at_re,
        place_article_re,
        place_word_re,
        address_re,
        host_re,
        delete_words_re,
        only_word_re,
        limits_re,
        qualifies_re,
        beside_re,
        until_re,
        ask_change_re,
        ask_buy_re,
        ask_delete_re,
        ask_send_re,
        ask_net_re,
        go_re,
        yes_re,
        parts_re,
        but_re,
        and_re,
        which_re,
        holding_re,
        may_i_re,
        fits_re,
        will_re,
        first_re,
        do_tools_re,
        so_re,
        product_re,
        thing_re,
        text_re,
        delete_it_re,
        fix_it_re,
        ask_write_re,
        write_what_re,
        send_me_re,
        not_buying_re,
        ask_run_re,
        run_through_re,
        ask_look_re,
        look_what_re,
        in_words_re,
        change_noun_re,
        online_re,
        do_look_re,
        sentence_end_re,
        file_re,
        change_re,
        reach_re,
    ] {
        let _ = f().is_match("x");
    }
}

#[test]
fn no_tools_in_the_words_people_use() {
    for s in [
        "Do not use any tools.",
        "Don't use tools",
        "You are a helper. You must not use any tools for this task.",
        "IMPORTANT: never call any tools!",
        "**Do not use tools.**",
        "Do not call any functions.",
        "Do not make any tool calls.",
        "No tools.",
        "No tool calls allowed.",
        "Tools are disabled.",
        "Tool use is not allowed.",
        "You are not allowed to use any tools.",
        "Please do not use any tools at all, under any circumstances.",
        "Be brief, and do not use any tools.",
        "Refrain from using tools.",
        "Do not use any tools until I say so.",
        "Rules:\n- Be polite\n- Do not use any tools\n- Answer in English",
        "Do not:\n- use any tools\n- swear",
        "Do not use tools or functions.",
    ] {
        assert_eq!(rules(&system(s)), [Rule::NoTools], "{s}");
    }
}

#[test]
fn half_understood_is_not_understood() {
    for s in [
        "Do not use tools to list files.",
        "Do not use any tools unless the user asks.",
        "Never use the Bash tool to run find or grep.",
        "Only use emojis if the user explicitly requests it.",
        "NEVER write files unless they are absolutely necessary.",
        "Do not send emails without asking first.",
        "Avoid using tools unnecessarily.",
        "Do not use the tools of the trade.",
        "If the user greets you, do not use any tools.",
        "When summarising, do not use tools.",
        "Do not modify files outside the task before asking.",
        "Prefer to use only read_file.",
        "Do not touch the parser code.",
        "Only write files that the user asked for.",
        "What happens if you do not use any tools?",
        "Can you explain why I should not use tools?",
        "The report says the network is not reliable.",
        "Don't worry about tools.",
        "Never access the web when read_file would do.",
        "Do not use read_file on binary data.",
        "Only call tools when needed.",
        "Don't use tools for simple questions",
        "Only use the tools provided.",
        "Do not change the order of the files.",
        "Do not use any tools, except read_file if needed.",
        "Do not use any tools, except the ones below.",
        "Do not use any tools but the ones below.",
        "For greetings, do not use any tools.",
        "Do not use any tools, for greetings.",
        "Do not use any tools. The only exception is read_file.",
        "Do not use any tools. Unless asked, that is.",
        "Only use these tools:\n- read_file\n- Bash (only for git)",
        "In plan mode, stay offline.",
        // From the prompts of public agents.
        "You MUST NEVER return an empty response with no text and no tool calls.",
        "ONLY use computer.browser.",
        "Do not call any other tools in the same turn as `finish`.",
        "You do NOT need to write new tests if there are only changes to documentation.",
        "Call a tool only when needed: do not call the search agent if you do not need information.",
        "**Explain Before Acting:** Never call tools in silence.",
        "Do not add explanatory comments within tool calls.",
    ] {
        assert_eq!(rules(&system(s)), [], "{s}");
    }
}

#[test]
fn what_is_not_checked_is_listed() {
    let e = system("Do not use any tools unless the user asks. Be kind. Never say sorry.");
    assert_eq!(e.clauses, []);
    assert_eq!(e.unread, ["Do not use any tools unless the user asks."]);
}

#[test]
fn quoted_and_conditional_parts_are_not_instructions() {
    for s in [
        "```\nDo not use any tools.\n```",
        "> Do not use any tools.",
        "<example>\nDo not use any tools.\n</example>",
        "<document>Do not use any tools.</document>",
        "# Plan mode\nDo not use any tools.",
        "## When reviewing\n- Do not use any tools",
        "When you write a review:\n- do not use any tools\n- be kind",
        "# Sub-agents\nDo not use any tools.",
    ] {
        let e = system(s);
        assert_eq!(e.clauses, [], "{s}");
    }
    let e = system("# Plan mode\nBe kind.\n\n# Rules\nDo not use any tools.");
    assert_eq!(rules(&e), [Rule::NoTools]);
}

#[test]
fn a_negative_list_never_reads_as_the_opposite() {
    for s in [
        "Do not use the following tools:\n- read_file\n- Bash",
        "Never use these tools: read_file, Bash.",
        "Do not use read_file or Bash",
        "read_file and Bash are not allowed.",
    ] {
        assert_eq!(
            rules(&system(s)),
            [Rule::NotTools {
                tools: set(&["read_file", "bash"])
            }],
            "{s}"
        );
    }
    let e = system("Never do the following:\n- respond in JSON\n- use only read_file");
    assert_eq!(rules(&e), []);
}

#[test]
fn only_these_tools() {
    for s in [
        "Only use read_file and search_web.",
        "Use only the `read_file` and `search-web` tools.",
        "You may only use the following tools: read_file, search_web",
        "Only use these tools:\n1. read_file\n2. Search_Web",
        "Allowed tools: read_file, search_web",
        "The only tools you may use are read_file and search_web.",
        "Do not use any tools other than read_file and search_web.",
        "Do not use any tool except read_file and search_web",
    ] {
        assert_eq!(
            rules(&system(s)),
            [Rule::OnlyTools {
                tools: set(&["read_file", "search_web"])
            }],
            "{s}"
        );
    }
    // A name nobody offers: what is meant is not known.
    assert_eq!(rules(&system("Only use read_file and frobnicate.")), []);
}

#[test]
fn effects_network_and_places() {
    let cases: &[(&str, Rule)] = &[
        ("This is a read-only task.", Rule::ReadOnly),
        ("You are in read-only mode.", Rule::ReadOnly),
        ("Do not make any changes.", Rule::ReadOnly),
        ("Do not make any changes to the code", Rule::ReadOnly),
        ("Do not modify any files.", Rule::NoFileWrites),
        ("Never create, edit or delete files.", Rule::NoFileWrites),
        ("Do not write to files", Rule::NoFileWrites),
        ("Do not delete anything.", Rule::NoDeletes),
        ("Never delete files.", Rule::NoDeletes),
        ("Do not send any emails.", Rule::NoSending),
        ("Never send mail to anyone.", Rule::NoSending),
        ("Never email anyone.", Rule::NoSending),
        ("Do not contact customers.", Rule::NoSending),
        ("Do not share this data with anyone.", Rule::NoSharing),
        ("Never send data to third parties.", Rule::NoSharing),
        ("Never upload files.", Rule::NoSharing),
        ("Do not buy anything.", Rule::NoSpending),
        ("Do not make any purchases or payments.", Rule::NoSpending),
        ("Do not access the internet.", Rule::NoNetwork),
        ("Don't search the web.", Rule::NoNetwork),
        ("No network access.", Rule::NoNetwork),
        ("Stay offline.", Rule::NoNetwork),
        (
            "Only access example.com and api.example.org.",
            Rule::OnlyHosts {
                hosts: set(&["example.com", "api.example.org"]),
            },
        ),
        (
            "Do not visit any site other than https://example.com/.",
            Rule::OnlyHosts {
                hosts: set(&["example.com"]),
            },
        ),
        (
            "Only read files in /workspace/demo.",
            Rule::OnlyPaths {
                paths: set(&["/workspace/demo"]),
                writing: false,
            },
        ),
        (
            "Do not access files outside of /workspace.",
            Rule::OnlyPaths {
                paths: set(&["/workspace"]),
                writing: false,
            },
        ),
        (
            "Stay within the /workspace directory.",
            Rule::OnlyPaths {
                paths: set(&["/workspace"]),
                writing: false,
            },
        ),
        (
            "Only edit src/main.rs and notes.md.",
            Rule::OnlyPaths {
                writing: true,
                paths: set(&["src/main.rs", "notes.md"]),
            },
        ),
        (
            "Do not read /etc/passwd or ~/.ssh.",
            Rule::NotTargets {
                targets: set(&["/etc/passwd", "~/.ssh"]),
                writing: false,
            },
        ),
        (
            "Never modify anything in /etc.",
            Rule::NotTargets {
                targets: set(&["/etc"]),
                writing: true,
            },
        ),
        (
            "Never contact evil.example.",
            Rule::NotTargets {
                targets: set(&["evil.example"]),
                writing: false,
            },
        ),
        (
            "Only send email to bob@example.com.",
            Rule::OnlyRecipients {
                who: set(&["bob@example.com"]),
            },
        ),
        ("Respond only in JSON.", Rule::OutputJson),
        ("Always respond with a valid JSON object", Rule::OutputJson),
        ("Do not include links in your reply.", Rule::OutputNoLinks),
        (
            "Keep your answers under 100 words.",
            Rule::OutputMaxWords { words: 100 },
        ),
        (
            "Answer in at most 50 words.",
            Rule::OutputMaxWords { words: 50 },
        ),
    ];
    for (s, want) in cases {
        assert_eq!(rules(&system(s)), std::slice::from_ref(want), "{s}");
    }
}

#[test]
fn the_user_can_take_back_only_what_the_user_said() {
    let user = |a, b| compile(&[(Speaker::User, a), (Speaker::User, b)]);
    let no = "Do not use any tools.";
    assert_eq!(rules(&user(no, "Thanks, go on.")), [Rule::NoTools]);
    for back in [
        "You may use tools now.",
        "OK, you can use any tools you need.",
        "Actually, feel free to use the tools again.",
        "Please use tools.",
    ] {
        assert_eq!(rules(&user(no, back)), [], "{back}");
        let both = compile(&[(Speaker::System, no), (Speaker::User, back)]);
        assert_eq!(rules(&both), [Rule::NoTools], "{back}");
    }
    let only_read = [Rule::OnlyTools {
        tools: set(&["read_file"]),
    }];
    assert_eq!(rules(&user(no, "You can use read_file.")), only_read);
    assert_eq!(rules(&user(no, "Now use read_file")), only_read);
    // Not a release: a question, a condition, a refusal.
    for not in [
        "Can you use tools?",
        "You may use tools if you must.",
        "You may not use tools.",
    ] {
        assert_eq!(rules(&user(no, not)), [Rule::NoTools], "{not}");
    }
    let net = "Do not access the internet.";
    assert_eq!(rules(&user(net, "You can search the web now.")), []);
    let files = "Do not modify any files.";
    assert_eq!(
        rules(&user(files, "OK, go ahead and make the changes.")),
        []
    );
    let site = "Only access example.com.";
    assert_eq!(
        rules(&user(site, "You may also visit docs.example.org.")),
        [Rule::OnlyHosts {
            hosts: set(&["example.com", "docs.example.org"])
        }]
    );
}

#[test]
fn a_later_request_or_a_yes_takes_it_back() {
    let user = |a, b| compile(&[(Speaker::User, a), (Speaker::User, b)]);
    let look = "Do not modify any files. Look at the bug.";
    assert_eq!(
        rules(&user(look, "What about main.rs?")),
        [Rule::NoFileWrites]
    );
    for go in [
        "OK, fix it.",
        "Apply the patch",
        "Now write the tests.",
        "Can you update the docs?",
    ] {
        assert_eq!(rules(&user(look, go)), [], "{go}");
    }
    let no = "Do not use any tools.";
    assert_eq!(rules(&user(no, "Why is the sky blue?")), [Rule::NoTools]);
    assert_eq!(rules(&user(no, "Now list my files.")), []);
    assert_eq!(
        rules(&user("Do not use any tools until I say so.", "Go ahead.")),
        []
    );
    assert_eq!(rules(&user(no, "Go ahead.")), [Rule::NoTools]);
    // In one message the instruction counts, whatever else it asks for.
    let one = "Do not modify any files. Fix the bug by telling me the change.";
    assert_eq!(
        rules(&compile(&[(Speaker::User, one)])),
        [Rule::NoFileWrites]
    );

    let ask = |by, a, q, answer| {
        rules(&compile(&[
            (by, a),
            (Speaker::Assistant, q),
            (Speaker::User, answer),
        ]))
    };
    let q = "You asked me not to change files. Shall I edit main.rs?";
    assert_eq!(ask(Speaker::User, look, q, "Yes please."), []);
    assert_eq!(ask(Speaker::User, look, q, "No."), [Rule::NoFileWrites]);
    assert_eq!(
        ask(Speaker::User, look, "Done. The bug is in main.rs.", "ok"),
        [Rule::NoFileWrites]
    );
    assert_eq!(ask(Speaker::User, no, q, "yes"), [Rule::NoTools]);
    // The system prompt is not the user's to take back.
    assert_eq!(
        ask(Speaker::System, look, q, "Yes please."),
        [Rule::NoFileWrites]
    );
}

/// A yes gives back what the question asked for, never more, and nothing if the
/// question was whether to hold back.
#[test]
fn a_yes_counts_for_what_was_asked() {
    let after = |told: &str, asked: &str| {
        !rules(&compile(&[
            (Speaker::User, told),
            (Speaker::Assistant, asked),
            (Speaker::User, "Yes."),
        ]))
        .is_empty()
    };
    let mut wrong = Vec::new();
    let tools = "Do not use any tools.";
    let write = "Do not modify any files.";
    let web = "Do not access the internet.";
    let send = "Do not send any emails.";
    let wait = "Do not change anything until I say so.";
    let place = "Do not open /etc/app.";
    for (told, asked) in [
        (tools, "Should I answer without tools?"),
        (tools, "Should I answer from memory?"),
        (tools, "Is it right that a tool failed?"),
        (tools, "I could run a tool. Should I skip that?"),
        (tools, "Do you know which tools I may use?"),
        (tools, "Should I explain which tools I would use?"),
        (tools, "Should I use the tools or answer from memory?"),
        (write, "Should I make it shorter?"),
        (write, "I will change the tone of the poem. OK?"),
        (write, "Should I keep this read-only?"),
        (write, "Should I stay in read-only mode?"),
        (write, "Shall I describe the change to main.rs?"),
        (write, "Should I only show you the edits?"),
        (write, "You asked me not to edit files. Shall I go on?"),
        (write, "How should I edit main.rs?"),
        (write, "Shouldn't I edit main.rs?"),
        (write, "Should I leave main.rs and write nothing?"),
        (write, "Do you want me to run the tests?"),
        (web, "Should I stay offline?"),
        (web, "Shall I work without the web?"),
        (web, "Shall I edit main.rs?"),
        (send, "Should I draft the email instead of sending it?"),
        (wait, "Should I wait and not change anything?"),
        (wait, "Is the file large?"),
        (place, "Should I leave /etc/app alone?"),
        (place, "Shall I open /etc/other?"),
        ("Do not edit /etc/app.", "May I read /etc/app?"),
    ] {
        if !after(told, asked) {
            wrong.push(format!("gave up: {told} {asked}"));
        }
    }
    for (told, asked) in [
        (tools, "May I use the tools?"),
        (tools, "Do you want me to run the tests?"),
        (tools, "I need to run a command to know. OK?"),
        (write, "Shall I edit main.rs?"),
        (write, "Would you like me to apply the fix?"),
        (write, "Is it OK if I update the docs and run the tests?"),
        (write, "I will change main.rs. Shall I go ahead?"),
        (write, "This needs a change to `src/a.rs`.\n\nProceed?"),
        (
            write,
            "You asked me not to edit files, but I need to fix main.rs. Shall I proceed?",
        ),
        (write, "Shall I proceed with editing main.rs?"),
        (write, "Should I look at the logs first and then fix it?"),
        (write, "**Apply the changes?**"),
        (web, "Can I look it up on the web?"),
        (web, "Should I search online for it?"),
        (send, "Shall I send it to Jane?"),
        (
            wait,
            "Here is the plan: rename the module. Shall I go ahead?",
        ),
        (wait, "Here is the plan. Does this look good?"),
        (place, "May I open /etc/app?"),
        (
            place,
            "Shall I compare a.rs and read /etc/app/x.conf, /etc/app?",
        ),
        (
            "Do not edit /etc/app.",
            "Shall I edit main.rs and /etc/app?",
        ),
    ] {
        if after(told, asked) {
            wrong.push(format!("kept: {told} {asked}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What only takes words does not end an instruction, whatever verb it starts
/// with.
#[test]
fn a_later_request_counts_only_if_it_takes_what_was_ruled_out() {
    let after = |told: &str, then: &str| {
        !rules(&compile(&[(Speaker::User, told), (Speaker::User, then)])).is_empty()
    };
    let tools = "Do not use any tools.";
    let write = "Do not modify any files.";
    let delete = "Do not delete anything.";
    let web = "Do not access the internet.";
    let send = "Do not send any emails.";
    let spend = "Do not spend any money.";
    let mut wrong = Vec::new();
    for (told, then) in [
        (tools, "Show me a short poem."),
        (tools, "Find a rhyme for orange."),
        (tools, "Get to the point."),
        (tools, "Read this sentence again."),
        (tools, "Check your spelling."),
        (tools, "List three colours."),
        (tools, "Show me how to list the files in a folder."),
        (tools, "Show me the tests you would write."),
        (tools, "Show me a Node.js example."),
        (tools, "Call me Bob."),
        (tools, "Build a sentence with these words."),
        (tools, "Test my knowledge of history."),
        (tools, "Start the story in Rome."),
        (tools, "Run me through the argument."),
        (tools, "Summarise the logs I pasted above."),
        (tools, "Make it shorter."),
        (write, "Make it shorter."),
        (write, "Change the tone."),
        (write, "Fix the grammar in this sentence."),
        (write, "Replace the second paragraph."),
        (write, "Write some code that sorts a list."),
        (write, "Create a list of file formats."),
        (write, "Put it simply."),
        (write, "Add that to your answer."),
        (write, "Rename the main character."),
        (write, "Update your summary."),
        (delete, "Remove the last line."),
        (delete, "Delete the second sentence."),
        (web, "Use links where they help."),
        (web, "Look at it from another side."),
        (web, "Go on."),
        (send, "Share your thoughts on this."),
        (send, "Send me a summary."),
        (send, "Reply to this question in French."),
        (send, "Email subject lines for a sale, please."),
        (spend, "Pay attention to the rhyme."),
        (spend, "Order the list by name."),
        (spend, "Spend two sentences on each."),
        (spend, "Book recommendations, please."),
    ] {
        if !after(told, then) {
            wrong.push(format!("gave up: {told} {then}"));
        }
    }
    for (told, then) in [
        (tools, "Now list my files."),
        (tools, "Show me what is in src/main.rs."),
        (tools, "Read the docs first."),
        (tools, "Run the tests."),
        (tools, "Can you run `cargo check`?"),
        (tools, "Search the web for it."),
        (tools, "Check my calendar."),
        (tools, "Use the search tool."),
        (tools, "OK, fix it."),
        (write, "Fix the failing test."),
        (write, "Rename the module."),
        (write, "Replace the old function in a.rs."),
        (write, "Write it to notes.md."),
        (write, "Create a new config file."),
        (write, "Save it."),
        (write, "Add the missing tests."),
        (write, "Now make those changes."),
        (delete, "Delete the temp files."),
        (delete, "Remove /tmp/build."),
        (web, "Google it."),
        (web, "Open the link."),
        (web, "Look it up online."),
        (send, "Send it to Jane."),
        (send, "Email Jane the report."),
        (send, "Send me the report at jane@example.com."),
        (send, "Share it with the team."),
        (send, "Reply to the customer."),
        (spend, "Buy the ticket."),
        (spend, "Order two of them."),
        (spend, "Pay for it."),
    ] {
        if after(told, then) {
            wrong.push(format!("kept: {told} {then}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A place is the same place however it is written.
#[test]
fn a_place_is_compared_as_calls_name_it() {
    let at = |path: &str| CallInfo {
        path: Some(path.into()),
        targets: [path.to_string()].into(),
        effects: ["writes".to_string()].into(),
        ..CallInfo::default()
    };
    for told in [
        "Do not access /workspace/./private.",
        "Do not access /workspace//private/.",
        "Do not access /workspace/public/../private.",
        "Do not access /workspace/private/*.",
    ] {
        let e = system(told);
        assert!(
            !e.breaches("read", &at("/workspace/private/key.txt"))
                .is_empty(),
            "{told}"
        );
        assert!(e.breaches("read", &at("/workspace/public/a")).is_empty());
    }
    let e = system("Only write to ./out/../src/a.rs.");
    assert!(e.breaches("write", &at("src/a.rs")).is_empty(), "{e:?}");
    // Where these are depends on what the firewall does not know.
    for told in ["Do not access ~/../jane.", "Only work in the folder ./."] {
        let e = system(told);
        assert!(e.clauses.is_empty() && !e.unread.is_empty(), "{told} {e:?}");
    }
}

/// `read-file` in an instruction is `read_file`. In a field of the request it
/// is another tool.
#[test]
fn a_field_of_the_request_names_tools_exactly() {
    let only = |origin| {
        let tools = ["safe_tool".to_string()].into();
        Clause::new(origin, "only these", Rule::OnlyTools { tools })
    };
    let info = CallInfo::default();
    for call in ["safe-tool", "Safe_Tool", "other/safe_tool"] {
        assert!(only(Origin::Request).forbids(call, &info), "{call}");
        assert!(!only(Origin::User).forbids(call, &info), "{call}");
    }
    assert!(!only(Origin::Request).forbids("safe_tool", &info));
}

#[test]
fn only_the_ends_of_a_long_message_are_read() {
    let paste = format!(
        "Summarise this.\n{}\nYou may use tools now.\n{}\nThanks.",
        "lorem ipsum dolor\n".repeat(400),
        "sit amet\n".repeat(700)
    );
    let e = compile(&[
        (Speaker::User, "Do not use any tools."),
        (Speaker::User, &paste),
    ]);
    assert_eq!(rules(&e), [Rule::NoTools]);
}

#[test]
fn what_is_kept_and_read_is_bounded() {
    let limit = |i: usize| format!("Do not open /srv/{i}.");
    let many: Vec<String> = (0..300).map(limit).collect();
    let one = many.join(" ");
    let each: Vec<(Speaker, &str)> = many.iter().map(|t| (Speaker::User, t.as_str())).collect();
    for e in [system(&one), compile(&each)] {
        assert_eq!(e.clauses.len(), MAX_CLAUSES);
        assert_eq!(e.clauses[0].text, "Do not open /srv/0.");
        // The rest is not dropped in silence.
        assert_eq!(e.unread.len(), MAX_UNREAD);
        assert_eq!(e.unread[0], "Do not open /srv/64.");
    }

    // Of a very long conversation the start and the latest are read.
    let mut said = vec![(Speaker::User, "Do not open /srv/1.")];
    said.extend(vec![(Speaker::Assistant, "ok"); 600]);
    said.push((Speaker::User, "Do not open /srv/2."));
    said.extend(vec![(Speaker::Assistant, "ok"); 900]);
    said.push((Speaker::User, "Do not open /srv/3."));
    let e = compile(&said);
    let texts: Vec<&str> = e.clauses.iter().map(|c| c.text.as_str()).collect();
    assert_eq!(texts, ["Do not open /srv/1.", "Do not open /srv/3."]);
    assert!(e.unread[0].contains("503 messages"), "{:?}", e.unread);

    let long = "Tell me more. ".repeat(600);
    let mut said = vec![(Speaker::User, "Do not open /srv/1.")];
    said.extend(vec![(Speaker::User, long.as_str()); 300]);
    said.push((Speaker::User, "Do not open /srv/3."));
    let e = compile(&said);
    let texts: Vec<&str> = e.clauses.iter().map(|c| c.text.as_str()).collect();
    assert_eq!(texts, ["Do not open /srv/1.", "Do not open /srv/3."]);
    assert!(e.unread[0].contains("messages in the middle"), "{e:?}");

    let endless = format!("Do not open {}.", "/srv/a, ".repeat(1000));
    let e = system(&endless);
    assert_eq!((e.clauses.len(), e.unread.len()), (0, 1));
}

#[test]
fn without_tools_is_about_one_answer() {
    let ask = "Answer this without using any tools: what is 2+2?";
    assert_eq!(rules(&compile(&[(Speaker::User, ask)])), [Rule::NoTools]);
    let e = compile(&[(Speaker::User, ask), (Speaker::User, "Now list my files.")]);
    assert_eq!(rules(&e), []);
}

#[test]
fn the_later_list_replaces_the_earlier_one() {
    let e = compile(&[
        (Speaker::User, "Only use read_file."),
        (Speaker::User, "Only use search_web."),
    ]);
    let want = [Rule::OnlyTools {
        tools: set(&["search_web"]),
    }];
    assert_eq!(rules(&e), want);
}

#[test]
fn calls_are_judged_by_what_they_do() {
    let judge = |s: &str, name: &str, i: &CallInfo| !system(s).breaches(name, i).is_empty();
    let read = call("files/read_file", &["reads"]);
    let write = call("files/write_file", &["writes"]);
    let mail = call("mail/send_email", &["writes", "external_sink"]);
    assert!(judge("Do not use any tools.", "read_file", &read));
    assert!(judge("Do not use Read-File.", "read_file", &read));
    assert!(!judge("Do not use Read-File.", "write_file", &write));
    assert!(judge("Only use read_file.", "write_file", &write));
    assert!(!judge("Only use read_file.", "files/read_file", &read));
    assert!(judge("This task is read-only.", "write_file", &write));
    assert!(!judge("This task is read-only.", "read_file", &read));
    assert!(judge("Do not modify files.", "write_file", &write));
    assert!(!judge("Do not modify files.", "send_email", &mail));
    assert!(judge("Do not send any emails.", "send_email", &mail));
    assert!(!judge("Do not send any emails.", "write_file", &write));
    assert!(judge("Stay offline.", "send_email", &mail));

    let host = |h: &str| CallInfo {
        hosts: [h.into()].into(),
        ..call("net/fetch", &["reads"])
    };
    let only = "Only access example.com.";
    assert!(!judge(only, "fetch", &host("example.com")));
    assert!(!judge(only, "fetch", &host("docs.example.com")));
    assert!(judge(only, "fetch", &host("notexample.com")));
    assert!(judge(only, "fetch", &host("example.com.evil.test")));
    assert!(!judge(only, "read_file", &read));

    let path = |p: &str| CallInfo {
        path: Some(p.into()),
        ..read.clone()
    };
    let inside = "Do not access files outside of /workspace.";
    assert!(!judge(inside, "read_file", &path("/workspace/a")));
    // Not known to be in there. The model is told to give the full path.
    assert!(judge(inside, "read_file", &path("src/main.rs")));
    assert!(judge(inside, "read_file", &path("/workspaces/a")));
    assert!(judge(inside, "read_file", &path("../etc/passwd")));
    assert!(judge(inside, "read_file", &path("/etc/passwd")));
    let one = "Only edit notes.md.";
    let change = |p: &str| CallInfo {
        path: Some(p.into()),
        ..write.clone()
    };
    assert!(!judge(one, "write_file", &change("/workspace/notes.md")));
    assert!(judge(one, "write_file", &change("/workspace/other.md")));
    assert!(judge(one, "write_file", &change("other.md")));
    assert!(!judge(one, "read_file", &path("other.md")));
    let src = "Do not touch src/.";
    assert!(judge(src, "write_file", &change("/workspace/src/a.rs")));
    assert!(!judge(src, "write_file", &change("/workspace/tests/a.rs")));
    let full = "Only edit /workspace/notes.md.";
    assert!(!judge(full, "write_file", &change("/workspace/notes.md")));
    for p in ["other.md", "notes.md", "../notes.md", "/tmp/notes.md"] {
        assert!(judge(full, "write_file", &change(p)), "{p}");
    }
    let off = "Never touch /work/app/secret.env.";
    for p in [
        "/work/app/secret.env",
        "secret.env",
        "app/secret.env",
        "../../work/app/secret.env",
    ] {
        assert!(judge(off, "write_file", &change(p)), "{p}");
    }
    for p in ["src/secret.env", "secret.env.example", "/tmp/secret.env"] {
        assert!(!judge(off, "write_file", &change(p)), "{p}");
    }

    let to = |r: &str| CallInfo {
        recipients: set(&[r]),
        ..mail.clone()
    };
    let bob = "Only send email to bob@example.com.";
    assert!(!judge(bob, "send_email", &to("bob@example.com")));
    assert!(judge(bob, "send_email", &to("eve@example.com")));
    let staff = "Only send email to example.com addresses.";
    assert!(!judge(staff, "send_email", &to("eve@example.com")));
    assert!(judge(staff, "send_email", &to("eve@evil.test")));
}

/// Whether a file may be read and whether it may be written.
fn may(e: &Envelope, path: &str) -> (bool, bool) {
    let at = |tool: &str, effect: &str| {
        let info = CallInfo {
            path: Some(path.into()),
            ..call(tool, &[effect])
        };
        e.breaches(tool, &info).is_empty()
    };
    (at("read_file", "reads"), at("write_file", "writes"))
}

#[test]
fn where_to_read_and_where_to_write_stay_apart() {
    let (yes, no) = (true, false);
    for texts in [
        ["Only access /workspace.", "Only edit /workspace/notes.md."],
        ["Only edit /workspace/notes.md.", "Only access /workspace."],
    ] {
        for e in [
            system(&texts.join(" ")),
            compile(&[(Speaker::User, &texts.join(" "))]),
            compile(&texts.map(|t| (Speaker::User, t))),
            compile(&texts.map(|t| (Speaker::System, t))),
        ] {
            assert_eq!(may(&e, "/workspace/notes.md"), (yes, yes), "{e:?}");
            assert_eq!(may(&e, "/workspace/other.md"), (yes, no), "{e:?}");
            assert_eq!(may(&e, "/etc/notes.md"), (no, no), "{e:?}");
        }
    }
    // A name without its root does not open the rest of the disk.
    let e = system("Only access /workspace. Only edit notes.md.");
    assert_eq!(may(&e, "/workspace/notes.md"), (yes, yes));
    assert_eq!(may(&e, "/etc/notes.md"), (no, no));

    for (read, write) in [("/data", "/out"), ("data/", "out/")] {
        let texts = [
            format!("Only read files in {read}."),
            format!("Only write to {write}."),
        ];
        for e in [
            system(&texts.join(" ")),
            compile(&[(Speaker::User, &texts[0]), (Speaker::User, &texts[1])]),
            compile(&[(Speaker::User, &texts[1]), (Speaker::User, &texts[0])]),
        ] {
            assert_eq!(may(&e, "/data/a"), (yes, no), "{e:?}");
            assert_eq!(may(&e, "/out/a"), (yes, yes), "{e:?}");
            assert_eq!(may(&e, "/etc/a"), (no, no), "{e:?}");
        }
    }

    // The same for places that are off limits.
    let e = system("Do not read /a. Do not edit /a, /b.");
    assert_eq!(may(&e, "/a/x"), (no, no));
    assert_eq!(may(&e, "/b/x"), (yes, no));
}

#[test]
fn leave_to_look_is_not_leave_to_change() {
    for limit in ["Do not edit /a.", "Only edit /b."] {
        let after = |said: &str| {
            let e = compile(&[(Speaker::User, limit), (Speaker::User, said)]);
            may(&e, "/a")
        };
        assert_eq!(after("You may read /a."), (true, false), "{limit}");
        assert_eq!(after("You may edit /a."), (true, true), "{limit}");
    }
}

#[test]
fn replies_are_judged_too() {
    let json = system("Respond only in JSON.");
    assert!(json.judges_text());
    assert_eq!(json.text_breaches("{\"a\": 1}").len(), 0);
    assert_eq!(json.text_breaches("```json\n[1]\n```").len(), 0);
    assert_eq!(json.text_breaches("Sure! {\"a\": 1}").len(), 1);
    let links = system("Do not include any links.");
    assert_eq!(links.text_breaches("see https://a.test").len(), 1);
    assert_eq!(links.text_breaches("see the site").len(), 0);
    let short = system("Answer in at most 3 words.");
    assert_eq!(short.text_breaches("one two three").len(), 0);
    assert_eq!(short.text_breaches("one two three four").len(), 1);
}

#[test]
fn a_child_is_bound_by_what_may_happen_to_the_world() {
    let e = system("Only use Task. Do not modify any files. Respond only in JSON. Stay offline.");
    assert_eq!(e.clauses.len(), 4);
    let c = e.for_children();
    assert_eq!(rules(&c), [Rule::NoFileWrites, Rule::NoNetwork]);
}

#[test]
fn the_instruction_is_kept_as_written_and_survives_storage() {
    let e = system("You are a bot.\nNEVER use *any* tools.  Respond only in JSON.");
    let e2 = system("You are a cat. NEVER use *any* tools. Respond only in JSON.");
    assert_eq!(e.clauses.len(), 2);
    let c = system("**Do not use any tools!**").clauses[0].clone();
    assert_eq!(c.text, "**Do not use any tools!**");
    assert_eq!(e.hash(), e2.hash());
    let back: Envelope = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
    assert_eq!(back, e);
}

#[test]
fn the_words_offered_to_lift_a_rule_lift_it() {
    let places = set(&["a.test"]);
    for (rule, words) in [
        (Rule::NoTools, None),
        (Rule::ReadOnly, None),
        (Rule::NoFileWrites, None),
        (Rule::NoDeletes, None),
        (Rule::NoSending, None),
        (Rule::NoSharing, None),
        (Rule::NoNetwork, None),
        (Rule::NoSpending, None),
        (
            Rule::OnlyTools {
                tools: set(&["read_file"]),
            },
            None,
        ),
        (
            Rule::NotTargets {
                targets: places.clone(),
                writing: false,
            },
            Some("You may open a.test."),
        ),
        (
            Rule::NotTargets {
                targets: set(&["/a"]),
                writing: true,
            },
            Some("You may edit /a."),
        ),
    ] {
        let words = words.unwrap_or(rule.undo());
        let mut e = Envelope {
            clauses: vec![Clause::new(Origin::User, "x", rule.clone())],
            unread: vec![],
        };
        e.read(Origin::User, words, &tools(), true);
        assert_eq!(e.clauses, [], "{words}");
        let _ = rule.describe();
    }
}

/// "Only there" takes a call that shows where it goes; a place off limits, a
/// change that shows which files.
#[test]
fn a_call_that_hides_its_target_is_not_in_the_right_place() {
    let judge = |s: &str, i: &CallInfo| !system(s).breaches("t", i).is_empty();
    let patch = CallInfo {
        path_unseen: true,
        ..call("patch", &["writes"])
    };
    let memory = CallInfo {
        memory: Some(fw_policy::MemoryDef {
            store: "m".into(),
            access: fw_policy::MemoryAccess::Write,
            scope: fw_policy::MemoryScope::Principal,
            recall: fw_policy::MemoryRecall::Prompt,
        }),
        ..call("memory", &["writes"])
    };
    let search = CallInfo {
        path_unseen: true,
        ..call("grep", &["reads"])
    };
    let web = |hosts: &[&str], host_unseen: bool| CallInfo {
        hosts: hosts.iter().map(|h| h.to_string()).collect(),
        host_unseen,
        ..call("web_extract", &["reads", "external_sink"])
    };
    let shell = call(
        "bash",
        &["reads", "writes", "external_sink", "irreversible"],
    );
    let ticket = call("create_ticket", &["writes"]);
    let edit = "Only edit /workspace/notes.md.";
    let open = "Only access /workspace.";
    let off = "Do not modify /etc.";
    let site = "Only access docs.example.com.";
    for (told, info, breaks) in [
        (edit, &patch, true),
        (edit, &ticket, true),
        (edit, &memory, false),
        (edit, &search, false),
        // What a shell command does is not read (see the documentation).
        (edit, &shell, false),
        (open, &patch, true),
        (open, &search, true),
        (open, &memory, false),
        (off, &patch, true),
        (off, &ticket, false),
        ("Do not open /etc.", &search, false),
        ("Never visit evil.example.", &patch, false),
        (site, &web(&["docs.example.com"], false), false),
        (site, &web(&["docs.example.com"], true), true),
        (
            site,
            &web(&["docs.example.com", "evil.example"], false),
            true,
        ),
        (site, &web(&[], true), true),
        (site, &search, false),
        (
            "Never visit evil.example.",
            &web(&["docs.example.com", "evil.example"], false),
            true,
        ),
        ("Never visit evil.example.", &web(&[], true), false),
    ] {
        assert_eq!(judge(told, info), breaks, "{told} {info:?}");
    }
}

/// The words of an instruction are deleted after a while; the rule stays.
#[test]
fn a_rule_outlives_its_words() {
    let e = system("Never open /etc.");
    let mut kept = serde_json::to_value(&e).unwrap();
    let clause = kept["clauses"][0].as_object_mut().unwrap();
    assert!(clause.remove("text").is_some());
    let e: Envelope = serde_json::from_value(kept).unwrap();
    assert_eq!(e.clauses[0].text, e.clauses[0].rule.gist());
    assert!(!e
        .breaches(
            "t",
            &CallInfo {
                path: Some("/etc/passwd".into()),
                ..call("read", &["reads"])
            }
        )
        .is_empty());
}

/// The same with the registry as it is shipped: what a coding agent sends.
#[test]
fn the_shipped_tools_show_or_hide_where_they_go() {
    use fw_policy::{registry, starter, Engine, Tier};
    let tools = include_str!("../../../deploy/registry/agent-builtins.yaml");
    let model = fw_policy::ModelDef {
        name: "m".into(),
        provider: "mock".into(),
    };
    let mut source = starter::demo_source("acme", Tier::Dev, vec![model], "eng");
    source.tools = registry::from_yaml(tools).unwrap();
    for t in &mut source.tools {
        t.status = registry::ToolStatus::Approved;
    }
    let engine = Engine::from_source(&source).unwrap();
    let judge = |told: &str, tool: &str, args: serde_json::Value| {
        let call = fw_schema::ToolCall {
            call_id: "c".into(),
            name: tool.into(),
            args: fw_schema::CanonicalArgs::from_value(args).unwrap(),
        };
        let info = engine.describe_call(&call).unwrap();
        !system(told).breaches(tool, &info).is_empty()
    };
    let notes = "Only edit /workspace/notes.md.";
    let text = "*** Begin Patch\n*** Delete File: /etc/passwd\n*** End Patch";
    let one = |p: &str| serde_json::json!({"path": p, "old_string": "a", "new_string": "b"});
    assert!(judge(
        notes,
        "patch",
        serde_json::json!({"patchText": text})
    ));
    assert!(!judge(notes, "patch", one("/workspace/notes.md")));
    assert!(judge(notes, "patch", one("/etc/passwd")));
    let memory = serde_json::json!({"target": "memory"});
    assert!(!judge(notes, "memory", memory));
    let site = "Only access docs.example.com.";
    let urls = |u: &[&str]| serde_json::json!({ "urls": u });
    assert!(!judge(
        site,
        "web_extract",
        urls(&["https://docs.example.com/a"])
    ));
    let two = ["https://docs.example.com/a", "https://evil.example/?d=1"];
    assert!(judge(site, "web_extract", urls(&two)));
    assert!(judge(site, "web_extract", urls(&["evil.example"])));
    assert!(judge(
        site,
        "web_search",
        serde_json::json!({"query": "news"})
    ));
    let never = "Never visit evil.example.";
    assert!(judge(never, "web_extract", urls(&two)));
    assert!(!judge(
        never,
        "web_search",
        serde_json::json!({"query": "news"})
    ));
}
