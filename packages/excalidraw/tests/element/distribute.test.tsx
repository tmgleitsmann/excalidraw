import {
  distributeHorizontally,
  distributeVertically,
} from "../../actions/index";
import { defaultLang, setLanguage } from "../../i18n";
import { Excalidraw } from "../../index";

import { API } from "../helpers/api";
import { UI, Pointer, Keyboard } from "../helpers/ui";
import {
  act,
  fireEvent,
  render,
  screen,
  unmountComponent,
} from "../test-utils";

const mouse = new Pointer("mouse");

// Scenario: three rectangles that will be distributed with gaps
const createAndSelectThreeRectanglesWithGap = () => {
  UI.clickTool("rectangle");
  mouse.down();
  mouse.up(100, 100);
  mouse.reset();

  UI.clickTool("rectangle");
  mouse.down(10, 10);
  mouse.up(100, 100);
  mouse.reset();

  UI.clickTool("rectangle");
  mouse.down(300, 300);
  mouse.up(100, 100);
  mouse.reset();

  // Last rectangle is selected by default
  Keyboard.withModifierKeys({ shift: true }, () => {
    mouse.click(0, 10);
    mouse.click(10, 0);
  });
};

// Scenario: three rectangles that will be distributed by their centers
const createAndSelectThreeRectanglesWithoutGap = () => {
  UI.clickTool("rectangle");
  mouse.down();
  mouse.up(100, 100);
  mouse.reset();

  UI.clickTool("rectangle");
  mouse.down(10, 10);
  mouse.up(200, 200);
  mouse.reset();

  UI.clickTool("rectangle");
  mouse.down(200, 200);
  mouse.up(100, 100);
  mouse.reset();

  // Last rectangle is selected by default
  Keyboard.withModifierKeys({ shift: true }, () => {
    mouse.click(0, 10);
    mouse.click(10, 0);
  });
};

describe("distributing", () => {
  beforeEach(async () => {
    unmountComponent();
    mouse.reset();

    await act(() => {
      return setLanguage(defaultLang);
    });
    await render(<Excalidraw handleKeyboardGlobally={true} />);
  });

  it("should distribute selected elements horizontally", async () => {
    createAndSelectThreeRectanglesWithGap();
    expect(API.getSelectedElements()[0].x).toEqual(0);
    expect(API.getSelectedElements()[1].x).toEqual(10);
    expect(API.getSelectedElements()[2].x).toEqual(300);

    API.executeAction(distributeHorizontally);

    expect(API.getSelectedElements()[0].x).toEqual(0);
    expect(API.getSelectedElements()[1].x).toEqual(150);
    expect(API.getSelectedElements()[2].x).toEqual(300);
  });

  it("should distribute selected elements vertically", async () => {
    createAndSelectThreeRectanglesWithGap();
    expect(API.getSelectedElements()[0].y).toEqual(0);
    expect(API.getSelectedElements()[1].y).toEqual(10);
    expect(API.getSelectedElements()[2].y).toEqual(300);

    API.executeAction(distributeVertically);

    expect(API.getSelectedElements()[0].y).toEqual(0);
    expect(API.getSelectedElements()[1].y).toEqual(150);
    expect(API.getSelectedElements()[2].y).toEqual(300);
  });

  it("should distribute selected elements horizontally based on their centers", async () => {
    createAndSelectThreeRectanglesWithoutGap();
    expect(API.getSelectedElements()[0].x).toEqual(0);
    expect(API.getSelectedElements()[1].x).toEqual(10);
    expect(API.getSelectedElements()[2].x).toEqual(200);

    API.executeAction(distributeHorizontally);

    expect(API.getSelectedElements()[0].x).toEqual(0);
    expect(API.getSelectedElements()[1].x).toEqual(50);
    expect(API.getSelectedElements()[2].x).toEqual(200);
  });

  it("should distribute selected elements vertically with based on their centers", async () => {
    createAndSelectThreeRectanglesWithoutGap();
    expect(API.getSelectedElements()[0].y).toEqual(0);
    expect(API.getSelectedElements()[1].y).toEqual(10);
    expect(API.getSelectedElements()[2].y).toEqual(200);

    API.executeAction(distributeVertically);

    expect(API.getSelectedElements()[0].y).toEqual(0);
    expect(API.getSelectedElements()[1].y).toEqual(50);
    expect(API.getSelectedElements()[2].y).toEqual(200);
  });

  describe.each(["x", "y"] as const)("along the %s axis", (axis) => {
    it.each([
      {
        name: "keeps evenly spaced centers when one shape spans the others",
        starts: [30, 0, 150],
        sizes: [20, 200, 20],
        centers: [40, 100, 160],
      },
      {
        name: "moves only the inner center when one shape spans the others",
        starts: [30, 0, 130],
        sizes: [20, 200, 20],
        centers: [40, 90, 140],
      },
      {
        name: "leaves equal gaps between separated shapes",
        starts: [30, 80, 150],
        sizes: [20, 20, 20],
        centers: [40, 100, 160],
      },
    ])("$name", ({ starts, sizes, centers }) => {
      const elements = starts.map((start, i) =>
        API.createElement({
          type: "rectangle",
          x: axis === "x" ? start : i * 60,
          y: axis === "y" ? start : i * 60,
          width: axis === "x" ? sizes[i] : 20,
          height: axis === "y" ? sizes[i] : 20,
        }),
      );
      API.setElements(elements);
      API.setSelectedElements(elements);

      fireEvent.click(
        screen.getByRole("button", {
          name:
            axis === "x" ? "Distribute horizontally" : "Distribute vertically",
        }),
      );

      const updated = elements.map((element) => API.getElement(element));
      const size = axis === "x" ? "width" : "height";
      const otherAxis = axis === "x" ? "y" : "x";
      expect(updated.map((el) => el[axis] + el[size] / 2)).toEqual(centers);
      expect(updated.map((el) => el[otherAxis])).toEqual([0, 60, 120]);
    });
  });
});
