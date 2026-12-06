module.exports = function(eleventyConfig) {
  eleventyConfig.addPassthroughCopy({
    "src/css": "css",
    "src/img": "img",
    "src/js": "js",
    "src/certs": "certs"
  });

  eleventyConfig.addFilter("tanggalIndo", function(date) {
    return new Date(date).toLocaleDateString('id-ID', {
      day: 'numeric', month: 'short', year: 'numeric'
    });
  });

  eleventyConfig.addFilter("isoDate", function(date) {
    return new Date(date).toISOString().slice(0, 10);
  });

  // TAMBAHKAN FILTER RECENT DI SINI
  eleventyConfig.addFilter("recent", function(posts, limit = 4) {
    return [...(posts || [])].reverse().slice(0, limit);
  });

  eleventyConfig.addFilter("related", function(posts, category, currentUrl, limit = 3) {
    if (!category) return [];
    return [...(posts || [])]
      .reverse()
      .filter(p => p.data.category === category && p.url !== currentUrl)
      .slice(0, limit);
  });

  return {
    dir: {
      input: "src",
      output: "_site"
    }
  };
};
