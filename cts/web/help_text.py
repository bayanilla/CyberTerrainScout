"""The short notes the gear menu's Help shows at the bottom of each page (report.gear_menu): what the page is for
and what to do on it, in a few sentences. Trusted markup, written here."""

RESULTS = ("<p><b>Results</b> of one analysis: the priorities it found, the reports and the files it wrote. "
           "Start with the executive summary, open the Explorer to see hosts and traffic, or Search the saved logs.</p>"
           "<p>A finding that was reached is a lead to check, not proof of exploitation.</p>")
SEARCH = ("<p><b>Search</b> this analysis' saved logs. Type a search such as <code>index=flows dst_port=445 | stats "
          "count by src_ip</code> and press Enter. Pick the data under <b>Search in</b>; click a field for its top "
          "values, and a value to add or exclude it.</p><p>The syntax and every command are under <b>How to search</b> "
          "on the left. Searches run on this machine only.</p>")
CASES = ("<p><b>Investigations</b> keep the analyses, pinned evidence, tasks and notes for one incident together. "
         "Open one to carry on, or start a <b>New investigation</b> to add evidence and analyze it.</p>")
CASE = ("<p>One <b>investigation</b>: its analyses, the leads to look at first, pinned evidence, tasks and the "
        "timeline. Add data to analyze more evidence, pin what matters from the Explorer or Search, and close it "
        "with a report when done.</p>")
ANALYZE = ("<p><b>Analyze files</b>: choose a folder or upload logs and, if you have one, a vulnerability scan. "
           "Scout reads them on this machine and writes reports, the Explorer and searchable copies.</p>"
           "<p>Under Options you can set your internal networks and add your own indicator list.</p>")
COMPARE = ("<p><b>Compare reports</b> from several sites or dates side by side: which hosts, findings and "
           "indicators appear in more than one.</p>")
OBSERVABLES = ("<p><b>Observables</b>: the addresses, domains and other values pinned across all investigations, "
               "and which investigations they appear in.</p>")
METRICS = ("<p><b>Metrics</b> for the investigations: how many are open, how long they take and where time goes.</p>")
IPINFO = ("<p><b>Country and network data</b> from the IPinfo Lite database: its date, and how to update it "
          "from a file or with your own token. Nothing is looked up online unless you turn that on.</p>")
