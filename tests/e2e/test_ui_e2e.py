"""A15: the real UI in a real browser (Chrome driven by Playwright), against a test server that
uses the FAKE biometric backends of the test suite and image FILES instead of a camera/sensor.

Covers: sign-in with an encrypted key file (A5), an N3 critical change with face, head-turn and
fingerprint files, the approver's pending list with the hash recomputed in the page (A12), the
N4 approval; and bad input: a wrong passphrase, and approving without reviewing.
Skipped when Playwright or a local Chrome is missing (`pip install playwright`; Chrome installed).
"""

import socket
import threading
import time

import pytest

playwright_api = pytest.importorskip("playwright.sync_api")

from app.contracts.common import Role  # noqa: E402
from app.crypto.keyfile import encrypt_private_key  # noqa: E402
from tests.fakes import make_face_image, make_finger_image  # noqa: E402
from tests.helpers import enrol_biometrics, make_app, make_user  # noqa: E402

pytestmark = pytest.mark.e2e
PASSPHRASE = "e2e passphrase, not a secret"  # noqa: S105 - test value


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module", params=[1, 2], ids=["1-prompt", "2-prompts"])
def world(request, tmp_path_factory):
    """One server per liveness setting (A19): a single head turn, and a sequence of two."""
    import uvicorn

    folder = tmp_path_factory.mktemp("e2e")
    app = make_app(liveness_prompts=request.param)
    app.state.services.formula.seed_demo()
    author = make_user(app, [Role.AUTHOR])
    approver = make_user(app, [Role.QP_APPROVER])
    locked = make_user(app, [Role.QA_APPROVER])  # 4.2: an approver whose biometrics are locked
    sec_admin = make_user(app, [Role.SEC_ADMIN])
    enroller = make_user(app, [Role.ENROLLER])
    enrol_biometrics(app, author, 5)
    enrol_biometrics(app, approver, 8)
    people = (("author", author), ("approver", approver), ("locked", locked), ("sec", sec_admin))
    people += (("enroller", enroller),)
    for name, user in people:
        key_file = folder / f"{name}.key.json"
        key_file.write_text(encrypt_private_key(user.private_key, PASSPHRASE), encoding="utf-8")
        user.key_file = key_file
    import cv2

    for identity in (5, 8):
        for label, image in (
            ("front", make_face_image(identity)),
            ("turn_left", make_face_image(identity, yaw=-0.3)),
            ("turn_right", make_face_image(identity, yaw=0.3)),
            ("finger", make_finger_image(identity)),
        ):
            ok, png = cv2.imencode(".png", image)
            assert ok
            (folder / f"{identity}_{label}.png").write_bytes(png.tobytes())
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 30
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.1)
    assert server.started, "test server did not start"
    yield {
        "url": f"http://127.0.0.1:{port}/ui/",
        "folder": folder,
        "author": author,
        "approver": approver,
        "locked": locked,
        "sec_admin": sec_admin,
        "enroller": enroller,
        "app": app,
    }
    server.should_exit = True
    thread.join(timeout=10)


@pytest.fixture(scope="module")
def playwright():
    with playwright_api.sync_playwright() as p:
        yield p


@pytest.fixture(scope="module")
def browser(playwright):
    try:
        browser = playwright.chromium.launch(channel="chrome", headless=True)
    except playwright_api.Error as exc:
        pytest.skip(f"no local Chrome for Playwright: {exc.message.splitlines()[0]}")
    yield browser
    browser.close()


def _page(browser, world, *, confirm=True, **context):
    page = browser.new_context(**context).new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    # sensitive actions ask for confirmation (4.5): accept by default, or refuse
    page.on("dialog", lambda dialog: dialog.accept() if confirm else dialog.dismiss())
    page.goto(world["url"])
    page.errors = errors
    return page


def _sign_in(page, user, passphrase=PASSPHRASE):
    page.set_input_files("#login-key", str(user.key_file))
    page.fill("#login-passphrase", passphrase)
    page.fill("#login-serial", user.serial)
    page.click("#login-go")


def _start(page, button, instruction, folder, identity):
    """Click a Start button; return the head-turn images for THIS challenge's sequence, in
    order (read from the challenge response: the screen may still show the old one)."""
    with page.expect_response(lambda r: r.url.endswith("/auth/challenge")) as response:
        page.click(button)
    sequence = response.value.json()["liveness_sequence"]
    playwright_api.expect(page.locator(instruction)).to_contain_text(", then ".join(sequence))
    return [str(folder / f"{identity}_{direction}.png") for direction in sequence]


def _result(page, selector, previous=""):
    """Wait until the result area shows something new (no eval: the page's CSP forbids it)."""
    expect = playwright_api.expect
    expect(page.locator(selector)).not_to_have_text(previous, timeout=20_000)
    expect(page.locator(selector)).not_to_have_text("", timeout=20_000)
    return page.inner_text(selector)


def test_a_wrong_passphrase_is_refused_in_the_page(browser, world):
    page = _page(browser, world)
    _sign_in(page, world["author"], "not the passphrase")
    playwright_api.expect(page.locator("#who")).to_contain_text("refused")
    assert "wrong passphrase" in page.inner_text("#who")
    assert page.input_value("#login-passphrase") == ""  # cleared even on failure


def test_propose_then_review_and_approve_in_the_browser(browser, world):
    folder = world["folder"]
    author = _page(browser, world)
    _sign_in(author, world["author"])
    playwright_api.expect(author.locator("#who")).to_contain_text("author")
    author.click("nav button[data-screen=formula]")
    author.click("#formula-load")
    author.wait_for_selector(
        "#change-parameter option[value=active_ingredient_dose]", state="attached"
    )
    author.select_option("#change-parameter", "active_ingredient_dose")
    author.fill("#change-value", "505")
    author.fill("#change-reason", "batch record review")
    author.fill("#change-reference", "CC-2026-014")
    turned = _start(author, "#change-start", "#change-instruction", folder, 5)
    author.set_input_files("#file-face", str(folder / "5_front.png"))
    author.set_input_files("#file-moved", turned)
    author.set_input_files("#file-finger", str(folder / "5_finger.png"))
    author.click("#change-submit")
    proposed = _result(author, "#change-result")
    assert '"status": "pending_approval"' in proposed, proposed
    assert author.errors == []

    approver = _page(browser, world)
    _sign_in(approver, world["approver"])
    playwright_api.expect(approver.locator("#who")).to_contain_text("qp_approver")
    approver.click("nav button[data-screen=approve]")
    # bad input first: signing before reviewing is refused by the page
    turned = _start(approver, "#approve-start", "#approve-instruction", folder, 8)
    approver.set_input_files("#approve-face", str(folder / "8_front.png"))
    approver.set_input_files("#approve-moved", turned)
    approver.set_input_files("#approve-finger", str(folder / "8_finger.png"))
    approver.click("#approve-submit")
    refused = _result(approver, "#approve-result")
    assert "review the change before signing" in refused

    approver.click("#approve-list")
    approver.wait_for_selector("#approve-table td:has-text('verified')")
    assert "505" in approver.inner_text("#approve-table")
    approver.click("#approve-table button:has-text('Review')")
    turned = _start(approver, "#approve-start", "#approve-instruction", folder, 8)  # fresh one
    approver.set_input_files("#approve-moved", turned)
    approver.click("#approve-submit")
    approved = _result(approver, "#approve-result", previous=refused)
    causes = [  # the refusal cause is only in the audit log (same message for every cause)
        (e.type.value, e.outcome, e.reason, e.details)
        for e in world["app"].state.services.audit.events(limit=500)[-6:]
    ]
    assert '"status": "approved_active"' in approved, (
        approved,
        causes,
    )
    assert approver.errors == []


def test_a_locked_approver_asks_the_sec_admin_then_approves_with_a_countersigner(browser, world):
    """improvements 4.2: the whole exception path in the UI."""
    from tests.helpers import PIN

    app, folder = world["app"], world["folder"]
    services = app.state.services
    for _ in range(3):  # the approver failed three biometric captures: locked
        services.degraded.record(
            world["locked"].subject_id, type("O", (), {"cause": "below_threshold"})()
        )
    assert services.degraded.is_locked(world["locked"].subject_id)

    author = _page(browser, world)  # a fresh pending change
    _sign_in(author, world["author"])
    playwright_api.expect(author.locator("#who")).to_contain_text("author")
    author.click("nav button[data-screen=formula]")
    author.click("#formula-load")
    author.wait_for_selector(
        "#change-parameter option[value=active_ingredient_dose]", state="attached"
    )
    author.select_option("#change-parameter", "active_ingredient_dose")
    author.fill("#change-value", "507")
    author.fill("#change-reason", "exception path test")
    author.fill("#change-reference", "CC-2026-099")
    turned = _start(author, "#change-start", "#change-instruction", folder, 5)
    author.set_input_files("#file-face", str(folder / "5_front.png"))
    author.set_input_files("#file-moved", turned)
    author.set_input_files("#file-finger", str(folder / "5_finger.png"))
    author.click("#change-submit")
    assert "pending_approval" in _result(author, "#change-result")

    locked = _page(browser, world)
    _sign_in(locked, world["locked"])
    playwright_api.expect(locked.locator("#who")).to_contain_text("qa_approver")
    locked.click("nav button[data-screen=approve]")
    locked.click("#approve-list")
    locked.click("#approve-table tr:has-text('507') button:has-text('Review')")
    locked.click("#approve-fallback summary")
    playwright_api.expect(locked.locator("#approve-fallback")).to_contain_text("EXCEPTION")
    locked.fill("#fb-ask-reason", "three refusals, batch waiting")
    locked.click("#fb-ask")
    asked = _result(locked, "#approve-result")
    assert '"status": "pending"' in asked, asked

    sec = _page(browser, world)  # accepts the confirmation before authorising
    _sign_in(sec, world["sec_admin"])
    playwright_api.expect(sec.locator("#who")).to_contain_text("sec_admin")
    sec.click("nav button[data-screen=exceptions]")
    sec.click("#exc-load")
    row = sec.locator("#exc-table tr:has-text('507')")
    playwright_api.expect(row).to_contain_text("locked")
    sec.fill("#exc-reason", "checked in person with the shift supervisor")
    row.locator("button:has-text('Authorise')").click()
    granted = _result(sec, "#exc-result")
    assert "authorisation_id" in granted, granted
    assert sec.errors == []

    locked.fill("#fb-pin", PIN)
    locked.set_input_files("#fb-key", str(world["approver"].key_file))
    locked.fill("#fb-passphrase", PASSPHRASE)
    locked.fill("#fb-serial", world["approver"].serial)
    locked.fill("#fb-cpin", PIN)
    locked.fill("#fb-reason", "biometrics locked, authorised by sec_admin")
    locked.click("#fb-submit")
    approved = _result(locked, "#approve-result", previous=asked)
    assert '"status": "approved_active"' in approved and '"exception": true' in approved, approved
    assert locked.errors == []


# ---- improvements 4.5: states, confirmation, keyboard, language ------------------------------


def test_a_button_is_disabled_and_the_page_says_it_is_working_during_a_request(browser, world):
    page = _page(browser, world)

    def slow(route):
        time.sleep(1.5)
        route.continue_()

    page.route("**/auth/challenge", slow)
    page.set_input_files("#login-key", str(world["author"].key_file))
    page.fill("#login-passphrase", PASSPHRASE)
    page.fill("#login-serial", world["author"].serial)
    page.click("#login-go")
    playwright_api.expect(page.locator("#login-go")).to_be_disabled()
    playwright_api.expect(page.locator("#busy")).to_contain_text("Working")
    playwright_api.expect(page.locator("#who")).to_contain_text("author", timeout=15_000)
    playwright_api.expect(page.locator("#login-go")).to_be_enabled()
    playwright_api.expect(page.locator("#busy")).to_have_text("")


def test_a_network_failure_is_shown_and_the_button_comes_back(browser, world):
    page = _page(browser, world)
    _sign_in(page, world["author"])
    playwright_api.expect(page.locator("#who")).to_contain_text("author")
    page.route("**/formulas/**", lambda route: route.abort())
    page.click("nav button[data-screen=formula]")
    page.click("#formula-load")
    playwright_api.expect(page.locator("#busy")).to_contain_text("Network error")
    playwright_api.expect(page.locator("#formula-load")).to_be_enabled()
    assert page.errors == []


def test_refusing_the_confirmation_signs_nothing(browser, world):
    from fastapi.testclient import TestClient

    from tests.helpers import propose_change

    client = TestClient(world["app"])
    created = propose_change(client, world["author"], "active_ingredient_dose", "509", face_id=5)
    assert created.status_code == 201, created.text
    page = _page(browser, world, confirm=False)
    _sign_in(page, world["approver"])
    playwright_api.expect(page.locator("#who")).to_contain_text("qp_approver")
    page.click("nav button[data-screen=approve]")
    page.click("#approve-list")
    page.click("#approve-table tr:has-text('509') button:has-text('Review')")
    turned = _start(page, "#approve-start", "#approve-instruction", world["folder"], 8)
    page.set_input_files("#approve-face", str(world["folder"] / "8_front.png"))
    page.set_input_files("#approve-moved", turned)
    page.set_input_files("#approve-finger", str(world["folder"] / "8_finger.png"))
    sent = []
    page.on("request", lambda r: sent.append(r.url) if r.url.endswith("/approve") else None)
    page.click("#approve-submit")
    playwright_api.expect(page.locator("#approve-result")).to_contain_text("cancelled")
    assert sent == []


def test_signing_in_works_with_the_keyboard_only(browser, world):
    page = _page(browser, world)
    page.set_input_files("#login-key", str(world["author"].key_file))
    page.focus("#login-passphrase")
    page.keyboard.type(PASSPHRASE)
    page.keyboard.press("Tab")
    page.keyboard.type(world["author"].serial)
    page.keyboard.press("Tab")
    page.keyboard.press("Enter")
    playwright_api.expect(page.locator("#who")).to_contain_text("author")


def test_only_the_login_screen_is_shown_before_signing_in(browser, world):
    page = _page(browser, world)
    playwright_api.expect(page.locator("#screen-login")).to_be_visible()
    playwright_api.expect(page.locator("nav")).to_be_hidden()
    playwright_api.expect(page.locator("#logout")).to_be_hidden()
    for screen in ("formula", "approve", "exceptions", "enrol", "events", "audit"):
        playwright_api.expect(page.locator(f"#screen-{screen}")).to_be_hidden()
    _sign_in(page, world["author"], "wrong passphrase")  # a refused sign-in opens nothing
    playwright_api.expect(page.locator("#who")).to_contain_text("refused")
    playwright_api.expect(page.locator("nav")).to_be_hidden()
    assert page.errors == []


def test_after_signing_in_only_the_tabs_of_ones_roles_are_shown(browser, world):
    page = _page(browser, world)
    _sign_in(page, world["author"])
    playwright_api.expect(page.locator("#who")).to_contain_text("author")
    playwright_api.expect(page.locator("#screen-login")).to_be_hidden()
    playwright_api.expect(page.locator("#screen-formula")).to_be_visible()  # first tab opened
    for screen in ("formula", "events"):
        playwright_api.expect(page.locator(f"nav button[data-screen={screen}]")).to_be_visible()
    for screen in ("approve", "exceptions", "enrol", "audit"):
        playwright_api.expect(page.locator(f"nav button[data-screen={screen}]")).to_be_hidden()
    assert page.errors == []


def test_signing_out_returns_to_the_login_screen(browser, world):
    page = _page(browser, world)
    page.click("#lang-toggle")
    _sign_in(page, world["author"])
    playwright_api.expect(page.locator("#who")).to_contain_text("author")
    page.click("#logout")
    playwright_api.expect(page.locator("#screen-login")).to_be_visible()
    playwright_api.expect(page.locator("nav")).to_be_hidden()
    playwright_api.expect(page.locator("#who")).to_have_text("Non connecté")  # French is kept
    assert page.errors == []


def test_the_enroller_sees_the_result_of_the_reference_enrolment(browser, world):
    page = _page(browser, world)
    _sign_in(page, world["enroller"])
    playwright_api.expect(page.locator("#screen-enrol")).to_be_visible()  # their only screen
    page.fill("#en-number", "E2E-ENROL-1")
    page.fill("#en-name", "Test person")
    page.fill("#en-function", "operator")
    page.select_option("#en-role", "author")
    page.fill("#en-end", "2099-01-01")
    page.fill("#en-pin", "135790")
    page.click("#en-create")
    playwright_api.expect(page.locator("#en-subject")).not_to_have_value("")
    page.set_input_files("#en-face", str(world["folder"] / "5_front.png"))
    page.set_input_files("#en-finger", str(world["folder"] / "5_finger.png"))
    page.click("#en-capture")
    # the panel used to stay empty: both answers must be shown, marked ok
    playwright_api.expect(page.locator("#en-result")).to_contain_text("fingerprint")
    playwright_api.expect(page.locator("#en-result")).to_have_attribute("data-status", "ok")
    assert page.errors == []


def test_the_interface_switches_to_french_and_back(browser, world):
    page = _page(browser, world)
    page.click("#lang-toggle")
    playwright_api.expect(page.locator("#login-go")).to_have_text("Se connecter")
    assert page.get_attribute("html", "lang") == "fr"
    _sign_in(page, world["author"], "mauvaise phrase")
    playwright_api.expect(page.locator("#who")).to_contain_text("refusée")
    page.click("#lang-toggle")
    playwright_api.expect(page.locator("#login-go")).to_have_text("Sign in")
    assert page.get_attribute("html", "lang") == "en"


# ---- improvements 4.6: the camera --------------------------------------------------------------


@pytest.fixture
def camera_browser(playwright, browser):
    """A separate Chrome process per camera test, with a FAKE camera (test pattern): no real
    device is used, and the simulated device is not shared with the other tests' pages.
    (`browser` first: it skips the test when no local Chrome is available.)"""
    camera = playwright.chromium.launch(
        channel="chrome",
        headless=True,
        args=["--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream"],
    )
    yield camera
    camera.close()


def _formula_capture(page, world):
    _sign_in(page, world["author"])
    playwright_api.expect(page.locator("#who")).to_contain_text("author")
    page.click("nav button[data-screen=formula]")
    page.click("#formula-load")
    page.wait_for_selector(
        "#change-parameter option[value=active_ingredient_dose]", state="attached"
    )
    page.select_option("#change-parameter", "active_ingredient_dose")
    page.click("#change-start")
    playwright_api.expect(page.locator("#change-capture")).to_be_visible()


def test_a_denied_camera_is_explained_and_files_remain_possible(camera_browser, world):
    page = _page(camera_browser, world, bypass_csp=True)
    page.add_init_script(
        "navigator.mediaDevices.getUserMedia = () => "
        "Promise.reject(new DOMException('denied', 'NotAllowedError'));"
    )
    page.reload()  # the script applies from the next load
    _formula_capture(page, world)
    page.click("#cam-on")
    playwright_api.expect(page.locator("#cam-status")).to_contain_text("permission")
    playwright_api.expect(page.locator("#cam-status")).to_contain_text("image files")
    assert page.errors == []


def _camera_on(camera_browser, world):
    page = _page(camera_browser, world, bypass_csp=True)
    _formula_capture(page, world)
    page.click("#cam-on")
    try:
        playwright_api.expect(page.locator("#cam-status")).to_contain_text("Camera on")
    except AssertionError as exc:
        raise AssertionError(page.inner_text("#log")) from exc
    assert page.locator("#cam").evaluate("v => v.srcObject !== null")
    return page


def test_the_camera_is_released_when_turned_off(camera_browser, world):
    page = _camera_on(camera_browser, world)
    page.click("#cam-off")
    playwright_api.expect(page.locator("#cam-status")).to_contain_text("off")
    assert page.locator("#cam").evaluate("v => v.srcObject === null")
    assert page.errors == []
    page.context.close()


def test_the_camera_is_released_when_leaving_the_screen(camera_browser, world):
    page = _camera_on(camera_browser, world)
    page.click("nav button[data-screen=events]")  # a tab every role has
    assert page.locator("#cam").evaluate("v => v.srcObject === null")
    playwright_api.expect(page.locator("#cam-status")).to_contain_text("off")
    assert page.errors == []
    page.context.close()
