# SD Card Capacity & Speed Tester and Counterfeit Detector

**sdtest.py** is a single-file, dependency-free Python 3 tool for macOS that tests an SD card (or any removable disk) for two things:

* Real usable capacity — does the card actually hold what it claims? This is the primary purpose: detecting counterfeit cards that report a large size but contain only a fraction of real flash.
* Approximate write and read speed — representative sequential throughput, measured directly against the raw device.
It writes a known, self-identifying pattern to the card and reads it back to verify it. Because the only reliable way to expose a fake is to actually store data and confirm it comes back intact, the test is destructive.

Please read the [HTML documentation](sdtest.html) for more information.


**Note:**
*sdtest.py is 100% written by Claude Code, based on my prompts for functionality.*

***Not using Claude? Start now!***