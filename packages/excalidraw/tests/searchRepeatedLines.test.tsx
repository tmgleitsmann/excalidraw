import { KEYS } from "@excalidraw/common";

import { Excalidraw } from "../index";

import { API } from "./helpers/api";
import { Keyboard } from "./helpers/ui";
import { fireEvent, render, screen } from "./test-utils";

it("finds the final digit on both identical lines in one text box", async () => {
  const originalScroll = Object.getOwnPropertyDescriptor(
    HTMLElement.prototype,
    "scrollIntoView",
  );
  HTMLElement.prototype.scrollIntoView = () => {};
  try {
    await render(<Excalidraw handleKeyboardGlobally />);
    API.setElements([
      API.createElement({ type: "text", text: "Step 1\nStep 1" }),
    ]);
    Keyboard.withModifierKeys({ ctrl: true }, () => Keyboard.keyPress(KEYS.F));
    fireEvent.change(screen.getByPlaceholderText("Find text on canvas..."), {
      target: { value: "1" },
    });

    const results = await screen.findAllByText("1", {
      selector: ".layer-ui__result-item b",
    });
    expect(results.length).toBe(2);
  } finally {
    if (originalScroll) {
      Object.defineProperty(
        HTMLElement.prototype,
        "scrollIntoView",
        originalScroll,
      );
    } else {
      Reflect.deleteProperty(HTMLElement.prototype, "scrollIntoView");
    }
  }
});
