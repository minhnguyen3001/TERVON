# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def calc(params)
    eval(params[:expr])
  end
end
